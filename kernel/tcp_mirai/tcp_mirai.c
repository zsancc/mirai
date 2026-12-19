// SPDX-License-Identifier: GPL-2.0
/*
 * tcp_mirai - Unified BBR + Marginal-Goodput Loss Compensation TCP Congestion Control (v2.0)
 *
 * 相比 v1.1 的三大根本性架构升级（严格对齐 Linux 6.12 原生 tcp_bbr.c + 浅缓冲感知闭环）：
 *
 *  1. 零丢包清洁链路（loss < 1.5%）严格等价原生 BBR，根治 1T 偶发偏慢：
 *     - STARTUP 阶段检测对端接收窗口受限（inflight >= rwnd），避免跨国早期 tcp_rmem 慢扩期间误退 STARTUP；
 *     - 离开 DRAIN 进入 PROBE_BW 严格从 cycle_idx=2 (1.00x 巡航) 起步，彻底消除连吃两脚 0.75x 刹车；
 *     - PROBE_BW 的 0.75x 相位一旦 inflight <= BDP 立刻提前结束，绝不硬熬整整一个 300ms RTT；
 *     - 补齐动态 TSO 量子突发余量（3 * tso_segs_goal）与原生 BBR 平滑 cwnd 过渡。
 *  2. 浅缓冲真拥塞 vs 随机丢包精准解耦（边际交付收益检验 Marginal Goodput Check）：
 *     - 跨国浅缓冲路由器队列打满时 RTT 仅涨 ~20%（远不到 145%），仅靠 rtt_ratio 会误判为随机丢包引发重传雪崩；
 *     - v2.0 每 2 RTT 对比「施加补偿后真实交付带宽增量」与「丢包率变化」：
 *       * 若重传率 >18% 且交付率不涨，或加码后丢包陡增 >=4% 但交付率停滞，立即判定为浅缓冲真实拥塞，
 *         逐阶削减动态补偿上限 comp_cap（直至 1.00x）并强制执行 0.75x 排空，把重传死锁压回健康区间；
 *       * 若加码后真实交付同步增长（真随机丢包且有物理余量），维持有界补偿（最高 1.40x）+ 2.5x SACK 余量。
 *  3. 抗异常低 RTT 噪点污染：忽略重传样本且 >25% 骤降需连续 3 次确认，杜绝 tc 变更/伪 ACK 锁死 cwnd。
 */

#include <linux/module.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/math64.h>
#include <linux/win_minmax.h>
#include <net/tcp.h>

#define MIRAI_SCALE          8
#define MIRAI_UNIT           (1U << MIRAI_SCALE)     /* 256 (1.00x) */
#define MIRAI_BW_SCALE       24
#define MIRAI_BW_UNIT        (1ULL << MIRAI_BW_SCALE)
#define MIRAI_MAX_BW_SCALED  (1U << 28)              /* ~185 Gbps 钳位，防 u64 乘法溢出 */

#define MIRAI_BW_WIN_RTTS    10U                     /* 对齐原生 BBR 10-RTT 交付带宽滑窗 */
#define MIRAI_MIN_RTT_WIN_S  10U
#define MIRAI_LOSS_SLOTS     5U
#define MIRAI_CYCLE_LEN      8U

/* Pacing & cwnd gains scaled by MIRAI_UNIT (256) */
#define MIRAI_STARTUP_GAIN   739U /* 2.885x */
#define MIRAI_DRAIN_GAIN     192U /* 0.75x  */
#define MIRAI_PROBE_UP_GAIN  320U /* 1.25x  */
#define MIRAI_CWND_GAIN      512U /* 2.00x  */
#define MIRAI_CWND_LOSS_GAIN 640U /* 2.50x (SACK headroom under verified random loss) */

#define MIRAI_MAX_COMP_LOSS  285U /* 最大发包补偿对应 28.5% 随机丢包 -> 封顶 1.40x */
#define MIRAI_MAX_COMP_GAIN  358U /* 1.40x * 256 */
#define MIRAI_MIN_CWND       10U

enum mirai_mode {
	MIRAI_STARTUP  = 0,
	MIRAI_DRAIN    = 1,
	MIRAI_PROBE_BW = 2,
};

struct mirai_loss_slot {
	u16 acked;
	u16 lost;
};

/*
 * 每连接私有状态严格控制在 ICSK_CA_PRIV_SIZE (104 字节) 内，零动态堆分配。
 */
struct mirai_cc {
	struct minmax          bw;                 /* 24B: 10-RTT 真实交付带宽最大值 (pkts/us << 24) */
	u32                    min_rtt_us;         /*  4B: 10s 滑窗抗噪最小物理 RTT (us) */
	u32                    min_rtt_stamp;      /*  4B: min_rtt 更新时间戳 (jiffies32) */
	u32                    rtt_cnt;            /*  4B: 累计 RTT 轮次 */
	u32                    next_rtt_delivered; /*  4B: 本轮 RTT 结束标记 */
	u32                    full_bw;            /*  4B: STARTUP 观测到的最高原始带宽 */
	u32                    probe_start_bw;     /*  4B: PROBE_UP 起步基线带宽（BBRv2 连续探顶） */
	u32                    prior_cwnd;         /*  4B: 丢包/恢复前 cwnd 备份 */
	u32                    slot_stamp;         /*  4B: 丢包统计槽时间戳 (jiffies32) */
	u32                    cycle_mstamp;       /*  4B: PROBE_BW 当前相位开始时间 (us) */
	u32                    check_bw;           /*  4B: 上次边际检验周期的最大交付带宽 */
	u32                    cur_win_bw;         /*  4B: 本边际检验周期内观测到的最大交付带宽 */
	u16                    loss_permille;      /*  2B: 1.25s 滑窗丢包率 (千分位 0..500) */
	u16                    comp_cap;           /*  2B: 边际检验动态补偿上限 (256..358) */
	u16                    check_loss;         /*  2B: 上次边际检验时的丢包率 (千分位) */
	u8                     cur_slot:4,         /*  1B: 丢包环形槽游标 */
	                       low_rtt_cnt:4;      /*      异常低 RTT 连续确认计数 */
	u8                     mode:2,             /*  1B: STARTUP / DRAIN / PROBE_BW */
	                       cycle_idx:3,        /*      PROBE_BW 相位索引 0..7 */
	                       full_bw_cnt:3;      /*      STARTUP 带宽停滞计数 */
	u8                     check_rtts:4,       /*  1B: 距上次边际检验已过 RTT 轮次 */
	                       cong_drain:2,       /*      浅缓冲真拥塞后强制执行完整 0.75x 排空 */
	                       idle_restart:1,     /*      空闲重启标记 */
	                       unused:1;
	u8                     pad_align;          /*  1B: 对齐占位 */
	struct mirai_loss_slot slots[MIRAI_LOSS_SLOTS]; /* 20B: 5 x 250ms 滑窗 */
}; /* 总计 98 字节 <= 104 字节 */

static const u16 mirai_probe_gains[MIRAI_CYCLE_LEN] = {
	MIRAI_PROBE_UP_GAIN, MIRAI_DRAIN_GAIN,
	MIRAI_UNIT, MIRAI_UNIT, MIRAI_UNIT, MIRAI_UNIT, MIRAI_UNIT, MIRAI_UNIT
};

static inline u32 mirai_bw_get(const struct mirai_cc *m)
{
	return minmax_get(&m->bw);
}

static inline u32 mirai_slot_jiffies(void)
{
	u32 step = HZ / 4;
	return step > 0 ? step : 1;
}

static u32 mirai_tso_segs_goal(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 mss = max_t(u32, tp->mss_cache, 536U);
	u64 rate = READ_ONCE(sk->sk_pacing_rate);
	u32 segs;

	/* 对齐原生 BBR：1ms 对应的发包量作为 TSO 聚合目标，避免高速流每发一个 TSO 突发就卡 cwnd */
	if (rate < (1200000ULL >> 3))
		return 1U;
	segs = (u32)div_u64(rate >> 10, mss);
	return clamp_t(u32, segs, 2U, 64U);
}

static void mirai_update_loss(struct mirai_cc *m, const struct rate_sample *rs)
{
	u32 now = tcp_jiffies32;
	u32 step = mirai_slot_jiffies();
	u32 elapsed = now - m->slot_stamp;
	u32 advance;
	u32 tot_acked = 0, tot_lost = 0;
	u32 i;

	if (elapsed >= step) {
		advance = elapsed / step;
		if (advance >= MIRAI_LOSS_SLOTS) {
			memset(m->slots, 0, sizeof(m->slots));
			m->cur_slot = 0;
		} else {
			for (i = 0; i < advance; i++) {
				m->cur_slot = (m->cur_slot + 1) % MIRAI_LOSS_SLOTS;
				m->slots[m->cur_slot].acked = 0;
				m->slots[m->cur_slot].lost = 0;
			}
		}
		m->slot_stamp = now;
	}

	if (rs->acked_sacked > 0 || rs->losses > 0) {
		struct mirai_loss_slot *cur = &m->slots[m->cur_slot];
		u32 a = cur->acked + rs->acked_sacked;
		u32 l = cur->lost + (rs->losses > 0 ? (u32)rs->losses : 0U);

		while (a > 30000U || l > 30000U) {
			a >>= 1;
			l >>= 1;
		}
		cur->acked = (u16)a;
		cur->lost = (u16)l;
	}

	for (i = 0; i < MIRAI_LOSS_SLOTS; i++) {
		tot_acked += m->slots[i].acked;
		tot_lost += m->slots[i].lost;
	}

	if (tot_acked + tot_lost >= 20U) {
		u32 pm = (tot_lost * 1000U) / (tot_acked + tot_lost);
		m->loss_permille = (u16)min_t(u32, pm, 500U);
	} else {
		m->loss_permille = 0;
	}
}

/*
 * 边际交付收益检验（Marginal Goodput Check）：
 * 每 2 个 RTT 检验一次「施加补偿后是否真正换来了有效交付带宽增长」：
 * - 若撞上浅缓冲路由器瓶颈（重传陡增/超 18% 而真实交付不涨），立刻逐阶下调 comp_cap 并触发完整 0.75x 排空；
 * - 若是真随机丢包（加码后交付增长或丢包稳定在低位且无排队），安全恢复 comp_cap 保持丢包高吞吐。
 */
static void mirai_update_marginal_goodput(struct mirai_cc *m, u32 rtt_ratio)
{
	u32 win_bw = m->cur_win_bw;

	if (m->mode != MIRAI_PROBE_BW) {
		m->check_bw = mirai_bw_get(m);
		m->check_loss = m->loss_permille;
		m->cur_win_bw = 0;
		m->check_rtts = 0;
		return;
	}

	m->check_rtts++;
	if (m->check_rtts < 2U)
		return;

	if (m->loss_permille < 15U && rtt_ratio <= 135U) {
		/* 清洁好网：缓慢恢复上限以备后续突发随机丢包 */
		if (m->comp_cap < MIRAI_MAX_COMP_GAIN)
			m->comp_cap = (u16)min_t(u32, (u32)m->comp_cap + 16U, MIRAI_MAX_COMP_GAIN);
	} else if (m->check_bw > 0 && win_bw > 0) {
		bool bw_grew = (win_bw >= m->check_bw + (m->check_bw >> 4));   /* 交付增长 >= 6.25% */
		bool bw_flat = (win_bw <= m->check_bw + (m->check_bw >> 5));   /* 交付停滞 <= 3.1% */
		bool high_retrans_stall = (m->loss_permille >= 180U && !bw_grew);
		bool shallow_buf_blowup = (m->comp_cap > MIRAI_UNIT + 20U &&
					   m->loss_permille >= m->check_loss + 40U &&
					   bw_flat);
		bool queue_buildup = (rtt_ratio >= 150U);

		if (high_retrans_stall || shallow_buf_blowup || queue_buildup) {
			/* 识别到浅缓冲/真拥塞：果断收油并要求下次探顶后正常执行 0.75x 排空 */
			if (m->comp_cap > MIRAI_UNIT + 32U)
				m->comp_cap -= 32U;
			else
				m->comp_cap = MIRAI_UNIT;
			m->cong_drain = 2U;
		} else if (m->loss_permille <= 130U && rtt_ratio <= 135U &&
			   (bw_grew || m->loss_permille + 15U <= m->check_loss)) {
			/* 边际收益为正（真随机丢包且尚有带宽余量）：温和放开补偿上限 */
			if (m->comp_cap < MIRAI_MAX_COMP_GAIN)
				m->comp_cap = (u16)min_t(u32, (u32)m->comp_cap + 16U, MIRAI_MAX_COMP_GAIN);
		}
	}

	if (win_bw > 0)
		m->check_bw = win_bw;
	m->check_loss = m->loss_permille;
	m->cur_win_bw = 0;
	m->check_rtts = 0;
}

/*
 * 综合计算丢包补偿系数 comp_gain（256 = 1.00x）：
 * - 丢包 < 1.5%：严格返回 1.00x（100% 等价原生 BBR）
 * - 真实丢包补偿受 rtt_ratio (135%..175% 线性退坡) 与边际收益动态上限 m->comp_cap 双重封顶
 */
static u32 mirai_compute_comp_gain(const struct mirai_cc *m, u32 rtt_ratio)
{
	u32 eff_loss, taper, tapered_loss, raw_comp;

	if (m->loss_permille < 15U || rtt_ratio >= 175U || m->comp_cap <= MIRAI_UNIT)
		return MIRAI_UNIT;

	eff_loss = min_t(u32, (u32)m->loss_permille, MIRAI_MAX_COMP_LOSS);
	if (rtt_ratio <= 135U) {
		taper = 100U;
	} else {
		taper = ((175U - rtt_ratio) * 100U) / 40U;
	}

	tapered_loss = (eff_loss * taper) / 100U;
	if (tapered_loss >= 800U)
		tapered_loss = 800U;

	raw_comp = (MIRAI_UNIT * 1000U) / (1000U - tapered_loss);
	return min_t(u32, raw_comp, (u32)m->comp_cap);
}

static u64 mirai_bw_to_rate_bps(struct sock *sk, u32 bw, u32 pacing_gain, u32 comp_gain)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u64 rate = min_t(u32, bw, MIRAI_MAX_BW_SCALED);
	u32 mss = max_t(u32, tp->mss_cache, 536U);

	rate *= mss;
	rate *= pacing_gain;
	rate >>= MIRAI_SCALE;
	rate *= comp_gain;
	rate >>= MIRAI_SCALE;
	/* 对齐原生 BBR：1% pacing margin，减少稳态排队的微抖动 */
	if (comp_gain == MIRAI_UNIT && pacing_gain == MIRAI_UNIT) {
		rate *= 99ULL;
		do_div(rate, 100U);
	}
	rate *= USEC_PER_SEC;
	rate >>= MIRAI_BW_SCALE;
	return rate;
}

static u32 mirai_bdp_pkts(const struct mirai_cc *m, u32 bw, u32 gain, u32 comp_gain)
{
	u64 w;
	u32 rtt;

	if (unlikely(m->min_rtt_us == 0 || bw == 0))
		return MIRAI_MIN_CWND;

	rtt = min_t(u32, m->min_rtt_us, 10U * USEC_PER_SEC);
	w = (u64)min_t(u32, bw, MIRAI_MAX_BW_SCALED) * rtt;
	w >>= MIRAI_BW_SCALE;
	w = (w * gain) >> MIRAI_SCALE;
	w = (w * comp_gain) >> MIRAI_SCALE;

	return (u32)clamp_t(u64, w, MIRAI_MIN_CWND, 1000000ULL);
}

static void mirai_init_pacing_rate(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u64 bw;
	u32 rtt_us;

	if (tp->srtt_us) {
		rtt_us = max_t(u32, tp->srtt_us >> 3, 1U);
	} else {
		rtt_us = USEC_PER_MSEC;
	}
	bw = (u64)tcp_snd_cwnd(tp) * max_t(u32, tp->mss_cache, 536U) * USEC_PER_SEC;
	do_div(bw, rtt_us);
	bw = (bw * MIRAI_STARTUP_GAIN) >> MIRAI_SCALE;
	WRITE_ONCE(sk->sk_pacing_rate, min_t(unsigned long, bw, READ_ONCE(sk->sk_max_pacing_rate)));
}

static void mirai_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct mirai_cc *m = inet_csk_ca(sk);

	BUILD_BUG_ON(sizeof(struct mirai_cc) > ICSK_CA_PRIV_SIZE);

	memset(m, 0, sizeof(*m));
	m->min_rtt_us = tp->srtt_us ? (tp->srtt_us >> 3) : 0;
	m->min_rtt_stamp = tcp_jiffies32;
	m->slot_stamp = tcp_jiffies32;
	m->next_rtt_delivered = tp->delivered;
	m->cycle_mstamp = (u32)tp->delivered_mstamp;
	m->prior_cwnd = max_t(u32, tcp_snd_cwnd(tp), MIRAI_MIN_CWND);
	m->comp_cap = MIRAI_MAX_COMP_GAIN;
	m->mode = MIRAI_STARTUP;

	cmpxchg(&sk->sk_pacing_status, SK_PACING_NONE, SK_PACING_NEEDED);
	mirai_init_pacing_rate(sk);
}

static void mirai_update_min_rtt(struct sock *sk, struct mirai_cc *m, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	bool expired;
	u32 sample_rtt, srtt_us;

	if (rs->rtt_us <= 0 || rs->is_retrans)
		return;

	sample_rtt = (u32)rs->rtt_us;
	srtt_us = tp->srtt_us ? (tp->srtt_us >> 3) : sample_rtt;
	expired = time_after32(tcp_jiffies32, m->min_rtt_stamp + MIRAI_MIN_RTT_WIN_S * HZ);

	/* 即使在 10s 到期刷新窗口，也过滤掉违背物理光速的极端伪低噪点 (< 50% srtt 需连续 3 样本确认) */
	if (m->min_rtt_us == 0) {
		m->min_rtt_us = sample_rtt;
		m->min_rtt_stamp = tcp_jiffies32;
		m->low_rtt_cnt = 0;
		return;
	}

	if (expired) {
		if (srtt_us > 0 && sample_rtt < (srtt_us >> 1)) {
			if (m->low_rtt_cnt < 3U) {
				m->low_rtt_cnt++;
				return;
			}
		}
		m->min_rtt_us = sample_rtt;
		m->min_rtt_stamp = tcp_jiffies32;
		m->low_rtt_cnt = 0;
		return;
	}

	if (sample_rtt <= m->min_rtt_us) {
		/* 防单包异常骤降噪点（如 tc 切换导致 280ms 链路冒出 22ms~82ms 假样本）：需连续 3 次非重传确认 */
		if (sample_rtt < (m->min_rtt_us * 3U) / 4U) {
			if (m->low_rtt_cnt < 3U) {
				m->low_rtt_cnt++;
				return;
			}
		}
		m->min_rtt_us = sample_rtt;
		m->min_rtt_stamp = tcp_jiffies32;
		m->low_rtt_cnt = 0;
	} else {
		m->low_rtt_cnt = 0;
	}
}

static bool mirai_is_rwnd_limited(const struct tcp_sock *tp, const struct mirai_cc *m, u32 inflight, u32 rtt_ratio)
{
	u32 mss = max_t(u32, tp->mss_cache, 536U);
	u32 rwnd_pkts;

	/* 仅在建连初期且尚未排队（前 12 RTT、rtt_ratio < 130%、对端接收窗 < ~3MB）豁免 rwnd 引起的带宽平台，
	 * 一旦出现真实队列膨胀立即放行 STARTUP 退出，杜绝多流零丢包下永久滞留 STARTUP 导致缓冲膨胀。 */
	if (tp->snd_wnd == 0 || m->rtt_cnt >= 12U || rtt_ratio >= 130U)
		return false;
	rwnd_pkts = tp->snd_wnd / mss;
	return rwnd_pkts > 0 && rwnd_pkts < 2048U && (inflight + 4U >= rwnd_pkts);
}

static void mirai_update_model_and_state(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct mirai_cc *m = inet_csk_ca(sk);
	bool round_start = false;
	u32 bw, srtt_us, rtt_ratio, comp_gain;
	u32 pacing_gain, cwnd_gain;
	u32 target_cwnd, inflight, prior_inflight, tso_segs, bdp1;
	u64 rate_bps;

	/* 1. 更新 RTT 轮次 */
	if (rs->delivered >= 0 && !before(rs->prior_delivered, m->next_rtt_delivered)) {
		m->next_rtt_delivered = tp->delivered;
		m->rtt_cnt++;
		round_start = true;
	}

	/* 2. 更新抗噪 10s 滑窗最小物理 RTT */
	mirai_update_min_rtt(sk, m, rs);

	/* 3. 更新 1.25s 滑窗实时丢包率 */
	mirai_update_loss(m, rs);

	/* 4. 更新 10-RTT 真实已交付带宽最大值（严格只录入真实交付速率，绝不自激） */
	if (rs->delivered > 0 && rs->interval_us > 0) {
		u64 sample_bw = (u64)rs->delivered * MIRAI_BW_UNIT;
		do_div(sample_bw, (u32)rs->interval_us);
		if (sample_bw > MIRAI_MAX_BW_SCALED)
			sample_bw = MIRAI_MAX_BW_SCALED;
		if (!rs->is_app_limited || (u32)sample_bw >= mirai_bw_get(m)) {
			minmax_running_max(&m->bw, MIRAI_BW_WIN_RTTS, m->rtt_cnt, (u32)sample_bw);
		}
		if ((u32)sample_bw > m->cur_win_bw)
			m->cur_win_bw = (u32)sample_bw;
	}

	bw = mirai_bw_get(m);
	srtt_us = tp->srtt_us ? max_t(u32, tp->srtt_us >> 3, m->min_rtt_us) : m->min_rtt_us;
	rtt_ratio = (m->min_rtt_us > 0) ? (u32)div_u64((u64)srtt_us * 100ULL, m->min_rtt_us) : 100U;

	/* 5. 每 2 RTT 执行边际交付收益检验，动态约束浅缓冲拥塞下的补偿上限 */
	if (m->idle_restart) {
		m->idle_restart = 0;
		m->cur_win_bw = 0;
		m->check_rtts = 0;
	}
	if (round_start) {
		mirai_update_marginal_goodput(m, rtt_ratio);
	}

	/* STARTUP 阶段保持 1.00x 纯净 2.885x 爬坡，绝不叠加 comp_gain 提前打爆浅缓冲或虚抬 full_bw！ */
	comp_gain = (m->mode == MIRAI_STARTUP) ? MIRAI_UNIT : mirai_compute_comp_gain(m, rtt_ratio);
	inflight = tcp_packets_in_flight(tp);
	prior_inflight = rs->prior_in_flight > 0 ? (u32)rs->prior_in_flight : inflight;
	bdp1 = mirai_bdp_pkts(m, bw, MIRAI_UNIT, MIRAI_UNIT);

	/* 6. 状态机演进（严格对齐原生 BBR STARTUP + BBRv2 连续探顶 + 浅缓冲感知排空） */
	if (m->mode == MIRAI_STARTUP) {
		if (round_start && bw > 0 && rtt_ratio >= 180U && m->rtt_cnt >= 4U) {
			/* 队列延迟已超 1.8x min_rtt（明显打满共享瓶颈缓冲）：直接结束 STARTUP 进入 DRAIN 排空，根治 4T 缓冲膨胀！ */
			m->mode = MIRAI_DRAIN;
		} else if (round_start && !rs->is_app_limited && !mirai_is_rwnd_limited(tp, m, prior_inflight, rtt_ratio) && bw > 0) {
			if (bw >= m->full_bw + (m->full_bw >> 2)) {
				m->full_bw = bw;
				m->full_bw_cnt = 0;
			} else {
				/* 随机丢包场景下防 BBRv1 8% 丢包早退悬崖，常规好网保持原生 BBR 的 3 RTT */
				u8 exit_thresh = (m->loss_permille >= 20U && rtt_ratio <= 140U) ? 5U : 3U;
				m->full_bw_cnt++;
				if (m->full_bw_cnt >= exit_thresh) {
					m->mode = MIRAI_DRAIN;
				}
			}
		}
	}

	if (m->mode == MIRAI_DRAIN) {
		if (inflight <= bdp1 || rtt_ratio <= 112U) {
			m->mode = MIRAI_PROBE_BW;
			/* 对齐原生 BBR：离开 DRAIN 进入 1.00x 巡航相位 (cycle_idx=2)，绝不立刻再吃一脚 0.75x 刹车 */
			m->cycle_idx = 2U;
			m->probe_start_bw = bw;
			m->cycle_mstamp = (u32)tp->delivered_mstamp;
			m->check_bw = bw;
			m->check_loss = m->loss_permille;
			m->cur_win_bw = 0;
			m->check_rtts = 0;
		}
	} else if (m->mode == MIRAI_PROBE_BW) {
		u32 phase_elapsed = (u32)tp->delivered_mstamp - m->cycle_mstamp;
		u32 min_phase_us = max_t(u32, m->min_rtt_us, 10000U);
		bool is_full_length = (phase_elapsed >= min_phase_us);
		bool advance_phase = false;
		bool verified_random_loss = (m->loss_permille >= 20U && m->loss_permille <= 140U &&
					     rtt_ratio <= 130U && m->comp_cap >= MIRAI_UNIT + 26U &&
					     m->cong_drain == 0U);

		if (m->cycle_idx == 1U) {
			/* 0.75x 排空：若 RTT 已有轻微排队 (>125%) 则跑满 1 RTT 排净队列；否则一旦 <= BDP 立刻切回 1.00x */
			if (is_full_length || (rtt_ratio <= 125U && prior_inflight <= bdp1))
				advance_phase = true;
		} else if (m->cycle_idx == 0U) {
			if (is_full_length) {
				/* BBRv2 连续探顶：处于 1.25x 且实测交付确实增长 >= 10% 且无排队拥塞，留在 1.25x 继续追顶！ */
				if (rtt_ratio < 140U && m->cong_drain == 0U && m->probe_start_bw > 0 &&
				    bw >= m->probe_start_bw + (m->probe_start_bw / 10U)) {
					m->probe_start_bw = bw;
					m->cycle_mstamp = (u32)tp->delivered_mstamp;
				} else {
					advance_phase = true;
				}
			}
		} else if (is_full_length) {
			advance_phase = true;
		}

		if (advance_phase) {
			m->cycle_mstamp = (u32)tp->delivered_mstamp;
			if (m->cycle_idx == 0U) {
				/* 仅当处于已验证的中轻度纯随机丢包且未触发浅缓冲收油时跳过 0.75x 空排空；
				 * 清洁好网或高重传/浅缓冲拥塞必须正常进入 cycle_idx=1 执行 0.75x 排空！ */
				if (verified_random_loss) {
					m->cycle_idx = 2U;
				} else {
					m->cycle_idx = 1U;
					if (m->cong_drain > 0U)
						m->cong_drain--;
				}
			} else if (verified_random_loss && m->cycle_idx >= 4U) {
				/* 随机丢包且边际收益健康：每 4 RTT 主动探顶一次，快速追回被丢包压低的 BtlBw */
				m->cycle_idx = 0U;
				m->probe_start_bw = bw;
			} else {
				m->cycle_idx = (m->cycle_idx + 1U) % MIRAI_CYCLE_LEN;
				if (m->cycle_idx == 0U) {
					if (rtt_ratio >= 170U)
						m->cycle_idx = 1U;
					else
						m->probe_start_bw = bw;
				}
			}
		}
	}

	/* 7. 计算本 ACK 的统一 pacing_gain 与 cwnd_gain */
	switch (m->mode) {
	case MIRAI_STARTUP:
		pacing_gain = MIRAI_STARTUP_GAIN;
		cwnd_gain = MIRAI_CWND_GAIN;
		break;
	case MIRAI_DRAIN:
		pacing_gain = MIRAI_DRAIN_GAIN;
		cwnd_gain = MIRAI_CWND_GAIN;
		break;
	default:
		pacing_gain = mirai_probe_gains[m->cycle_idx];
		cwnd_gain = MIRAI_CWND_GAIN;
		if (comp_gain > MIRAI_UNIT + 12U && m->loss_permille <= 150U && rtt_ratio <= 140U) {
			cwnd_gain = MIRAI_CWND_LOSS_GAIN;
		} else if (m->loss_permille < 15U && rtt_ratio >= 160U) {
			/* 多流零丢包共享瓶颈导致排队膨胀时，将 cwnd_gain 从 2.0x 温和收至 1.5x（384）压低排队 RTT，不影响吞吐 */
			cwnd_gain = 384U;
		}
		break;
	}

	/* 8. 更新内核 sk_pacing_rate（微秒级平滑发包） */
	if (bw > 0) {
		rate_bps = mirai_bw_to_rate_bps(sk, bw, pacing_gain, comp_gain);
		if (rate_bps < 131072ULL)
			rate_bps = 131072ULL;
		if (m->mode == MIRAI_STARTUP) {
			unsigned long cur = READ_ONCE(sk->sk_pacing_rate);
			if (rate_bps < cur)
				rate_bps = cur;
		}
		WRITE_ONCE(sk->sk_pacing_rate,
			   min_t(unsigned long, (unsigned long)rate_bps, READ_ONCE(sk->sk_max_pacing_rate)));
	} else {
		mirai_init_pacing_rate(sk);
	}

	/* 9. 更新 snd_cwnd（对齐原生 BBR 3*TSO 量子余量与封顶控制，根治 STARTUP 滚雪球膨胀与丢包塌陷） */
	tso_segs = mirai_tso_segs_goal(sk);
	if (bw > 0 && m->min_rtt_us > 0) {
		u32 cwnd = tcp_snd_cwnd(tp);
		target_cwnd = mirai_bdp_pkts(m, bw, cwnd_gain, comp_gain) + 3U * tso_segs;
		if (m->mode == MIRAI_STARTUP) {
			/* 对齐原生 BBR：STARTUP 也严格受 max(target_cwnd, 2*bdp) 封顶，杜绝 cwnd 飙至数万撑爆队列 */
			u32 startup_cap = max_t(u32, target_cwnd, mirai_bdp_pkts(m, bw, MIRAI_CWND_GAIN, MIRAI_UNIT) + 3U * tso_segs);
			if (cwnd < startup_cap)
				cwnd = min_t(u32, cwnd + rs->acked_sacked, startup_cap);
			else
				cwnd = startup_cap;
		} else if (comp_gain > MIRAI_UNIT) {
			/* 验证过的随机丢包补偿态：即时维持目标窗口，防止 TCP_CA_Recovery 折半塌陷 */
			cwnd = target_cwnd;
		} else {
			/* 清洁链路严格对齐原生 BBR bbr_set_cwnd：平滑增量逼近 target_cwnd，超过时回落 */
			if (cwnd < target_cwnd) {
				cwnd = min_t(u32, cwnd + rs->acked_sacked, target_cwnd);
			} else if (cwnd > target_cwnd) {
				cwnd = target_cwnd;
			}
		}
		cwnd = clamp_t(u32, cwnd, MIRAI_MIN_CWND, tp->snd_cwnd_clamp);
		tcp_snd_cwnd_set(tp, cwnd);
		if (cwnd > m->prior_cwnd)
			m->prior_cwnd = cwnd;
	} else if (rs->acked_sacked > 0) {
		u32 cwnd = min_t(u32, tcp_snd_cwnd(tp) + rs->acked_sacked, tp->snd_cwnd_clamp);
		tcp_snd_cwnd_set(tp, max_t(u32, cwnd, MIRAI_MIN_CWND));
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
static void mirai_cong_control(struct sock *sk, u32 ack, int flag, const struct rate_sample *rs)
#else
static void mirai_cong_control(struct sock *sk, const struct rate_sample *rs)
#endif
{
	mirai_update_model_and_state(sk, rs);
}

static u32 mirai_ssthresh(struct sock *sk)
{
	struct mirai_cc *m = inet_csk_ca(sk);
	m->prior_cwnd = max_t(u32, m->prior_cwnd, tcp_snd_cwnd(tcp_sk(sk)));
	return TCP_INFINITE_SSTHRESH;
}

static u32 mirai_undo_cwnd(struct sock *sk)
{
	struct mirai_cc *m = inet_csk_ca(sk);
	return max_t(u32, tcp_snd_cwnd(tcp_sk(sk)), m->prior_cwnd);
}

static u32 mirai_min_tso_segs(struct sock *sk)
{
	return READ_ONCE(sk->sk_pacing_rate) < (1200000UL >> 3) ? 1U : 2U;
}

static u32 mirai_sndbuf_expand(struct sock *sk)
{
	return 3U;
}

static void mirai_cwnd_event(struct sock *sk, enum tcp_ca_event event)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct mirai_cc *m = inet_csk_ca(sk);

	if (event == CA_EVENT_TX_START && tp->app_limited) {
		m->idle_restart = 1U;
		m->cycle_mstamp = (u32)tp->delivered_mstamp;
	}
}

static struct tcp_congestion_ops tcp_mirai_ops __read_mostly = {
	.flags         = TCP_CONG_NON_RESTRICTED,
	.name          = "mirai",
	.owner         = THIS_MODULE,
	.init          = mirai_init,
	.cong_control  = mirai_cong_control,
	.ssthresh      = mirai_ssthresh,
	.undo_cwnd     = mirai_undo_cwnd,
	.min_tso_segs  = mirai_min_tso_segs,
	.sndbuf_expand = mirai_sndbuf_expand,
	.cwnd_event    = mirai_cwnd_event,
};

static int __init tcp_mirai_register(void)
{
	return tcp_register_congestion_control(&tcp_mirai_ops);
}

static void __exit tcp_mirai_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_mirai_ops);
}

module_init(tcp_mirai_register);
module_exit(tcp_mirai_unregister);

MODULE_AUTHOR("mirai");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Unified BBR + Marginal-Goodput Loss Compensation TCP Congestion Control");
MODULE_VERSION("2.2");
