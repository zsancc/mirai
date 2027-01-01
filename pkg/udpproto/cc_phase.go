package udpproto

import "time"

// 降速后覆盖一个完整的反馈周期和排空尾部。若队列在下降，继续按单流处理。
// 只有明确观察到排空无效时才放宽探测，且需要定期重新取得证据。
func (m *MiraiCC) observeDrain(q queueEstimate, now int64, fresh bool) bool {
	if fresh && m.observeUntil != 0 {
		m.drainMinQ = min(m.drainMinQ, q.latest)
		m.drainPeakQ = max(m.drainPeakQ, q.delay)
		if now >= m.observeUntil {
			m.observeUntil = 0
			// 探测峰值可能在降速后才反馈，排空后队列也可能再次升高。
			// 只有整个观察期的波动都很小，才凭单轮判定降速无效。
			floor := min(m.drainMinQ, q.delay)
			stalled := floor+q.target/2 >= max(m.drainStartQ, m.drainPeakQ)
			// 两轮降速后的下沿仍在排队目标以上且没有明显下降，
			// 即使每次峰谷差很大，也有持续回填。排到目标以下的
			// 单流不能仅因下沿相近就被判为共享。
			repeated := m.priorDrainAt != 0 && now-m.priorDrainAt <= int64(time.Second) &&
				min(m.priorFloor, m.drainMinQ) >= q.target && m.drainMinQ+q.target/3 >= m.priorFloor
			m.priorFloor, m.priorDrainAt = m.drainMinQ, now
			if m.drainMinQ >= q.target/2 && (stalled || repeated) &&
				m.drainMinQ < 75*time.Millisecond && !m.path.unverified && !m.path.active() {
				// 放宽预算后出现的高队列可能由本端造成。续期时保留
				// 初次判定的排队下沿和交付率，避免把它们也跟着抬高。
				if now >= m.sharedUntil {
					m.sharedSince, m.sharedBaseQ = now, m.drainMinQ
					m.sharedGoodput = 0
					if m.prevWinSendRate > 0 {
						m.sharedGoodput = m.prevWinGoodput
					}
				}
				m.sharedUntil = now + int64(3*time.Second)
				m.sharedFloor, m.sharedPeak = m.drainMinQ, m.drainPeakQ
			}
		}
	}
	if q.delay < q.target/2 {
		m.sharedUntil, m.priorDrainAt = 0, 0
	}
	return now < m.sharedUntil
}

func (m *MiraiCC) enterDrain(q queueEstimate, now int64, severe bool) {
	m.startupDrain = m.phase == miraiStartup
	m.phase, m.phaseAt = miraiDrain, now
	m.drainSevere = severe
	m.drainForced = false
	m.drainStartQ = max(q.latest, q.delay)
	m.observeUntil = 0
}

func (m *MiraiCC) advancePhase(q queueEstimate, shared, limited, newRound bool, goodput float64, now, rtt int64, feedback time.Duration) float64 {
	if m.path.active() {
		return 1
	}
	// 平滑值反映常驻排队，最近样本用于约束快速增长的队列。
	limit := q.severe
	if shared {
		// 只放宽持续排队的预算。短时剧增和交付停涨伴随损失上升
		// 仍须及时降速，单独的随机损失不能推翻此前的回填证据。
		margin := min(8*time.Millisecond, q.target/3)
		// 用已观察到的峰值区分正常波动与新增压力。最多再放宽
		// 一份余量，避免跟着深队列一直上移。
		limit += margin + min(margin, max(0, m.sharedPeak-q.severe))
	}
	severe := q.delay >= limit || q.latest >= 2*q.severe
	pressure := severe || (!shared && q.delay >= q.target && q.latest >= q.target)
	underHint := m.hintRateBps > 0 && m.maxBW < m.hintRateBps*0.90 && m.bwCeiling == 0
	switch m.phase {
	case miraiStartup:
		if !limited && (severe || m.drainForced) {
			m.enterDrain(q, now, true)
		} else if newRound {
			if m.maxBW >= m.fullBW*1.15 {
				m.fullBW, m.fullBWCount = m.maxBW, 0
			} else {
				m.fullBWCount++
			}
			if m.fullBWCount >= 3 || (pressure && m.fullBWCount > 0) {
				m.enterDrain(q, now, pressure)
			}
		}
	case miraiDrain:
		duration := rtt * 3 / 4
		clean := q.latest < q.target/2
		if m.startupDrain {
			duration = rtt * 3 / 2
			// 第一次采样也可能已经带着队列。若降速确实在排空，
			// 按约 30% 的净排空速率留足时间，让基线降到空管道 RTT。
			if q.latest+q.target/3 < m.drainStartQ {
				duration = max(duration, min(4*rtt, rtt+int64(m.drainStartQ)*10/3))
			}
			clean = q.latest == 0 && q.delay < q.target/2
		}
		if now-m.phaseAt >= duration || (clean && now-m.phaseAt >= rtt/2) {
			m.phase, m.phaseAt, m.cruiseRnds = miraiCruise, now, 0
			m.observeUntil = now + int64(feedback+max(q.latest, feedback/2))
			m.drainMinQ, m.drainPeakQ = q.latest, q.delay
		}
	case miraiCruise:
		if !limited && (m.drainForced || (m.observeUntil == 0 && (severe || pressure))) {
			m.enterDrain(q, now, severe)
		} else if now-m.phaseAt >= rtt {
			m.phaseAt = now
			if !limited && !pressure {
				m.cruiseRnds++
				if m.cruiseRnds >= 2 || underHint {
					m.phase, m.cruiseRnds = miraiProbeUp, 0
					m.probeStartGP = m.maxBW
				}
			}
		}
	case miraiProbeUp:
		if !limited && (m.drainForced || pressure || severe) {
			m.enterDrain(q, now, severe)
		} else if now-m.phaseAt >= rtt {
			m.phaseAt = now
			current := max(m.maxBW, goodput)
			if !limited && (current > m.probeStartGP*1.04 || underHint) {
				m.probeStartGP = current
			} else {
				m.phase, m.cruiseRnds = miraiCruise, 0
			}
		}
	}

	// 有持续积压时巡航不加压。保留一次受剩余空间约束的带宽探测，
	// 否则每次降速后测到的较低交付量又会成为下一轮上限。
	persistent := shared && min(m.sharedFloor, q.delay) >= q.severe
	if persistent && !severe && m.phase != miraiDrain {
		if m.phase == miraiProbeUp && q.latest <= q.delay+q.target/10 {
			return 1 + min(0.12, float64(max(0, limit-q.latest))/float64(rtt))
		}
		return 1
	}
	switch m.phase {
	case miraiStartup:
		if pressure {
			return 1.25
		}
		return 2.60
	case miraiDrain:
		if m.startupDrain || severe {
			return 0.70
		}
		return 0.85
	case miraiProbeUp:
		// 用排队预算限制一个 RTT 的额外在途字节，避免长 RTT 探顶冲穿浅缓冲。
		return 1 + min(0.32, 1.5*float64(q.target)/float64(rtt))
	default:
		// 已确认共享且刚完成降速时，旧反馈不应再叠加一轮降速。
		if !limited && severe && (!shared || m.observeUntil == 0) {
			return 0.80
		}
		if shared && !pressure {
			return 1.04
		}
		return 1
	}
}
