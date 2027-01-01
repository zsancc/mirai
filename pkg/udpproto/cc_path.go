package udpproto

import "time"

// 同一份快照用于排队估计和探测。仅判丢或重复 ACK 时，最近一次 RTT
// 仍可用于计算窗口，但不能作为新的排空证据。
type rttReading struct {
	srtt, minRTT, latest, variation time.Duration
	sampledAt, minAt                int64
	seq                             uint64
}

func (r *RTTStats) reading() rttReading {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return rttReading{r.srtt, r.minRTT, r.latestRTT, r.rttvar, r.sampledAt, r.minRTTAt, r.sampleSeq}
}

// 下调只走 Update 的低样本过滤。排空验证只能确认当前值或上调，
// 且不得覆盖接收线程在本次计算期间已收到的新样本。
func (r *RTTStats) confirmMin(sample rttReading, measured time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sampleSeq != sample.seq || measured < r.minRTT {
		return false
	}
	r.minRTT = measured
	r.minRTTAt = sample.sampledAt
	r.lowCandCnt = 0
	return true
}

type queueEstimate struct {
	delay, latest, target, severe time.Duration
}

func (s rttReading) queue() queueEstimate {
	// 短链路按基线缩小目标。抖动余量有上限，避免排队本身把阈值越推越高。
	budget := min(16*time.Millisecond, max(4*time.Millisecond, s.minRTT/8))
	target := min(2*budget, max(budget, 2*s.variation))
	return queueEstimate{
		delay: max(0, s.srtt-s.minRTT), latest: max(0, s.latest-s.minRTT),
		target: target, severe: min(44*time.Millisecond, target+2*budget),
	}
}

func (q queueEstimate) compensation() float64 {
	if q.delay >= q.target && q.latest >= q.severe {
		return 0
	}
	return min(1.0, max(0.0, float64(q.severe-q.delay)/float64(q.severe-q.target)))
}

// drainSamples 记录低在途量下的 RTT 下沿。若下沿仍在明显下降，
// 从新的低点重新计时，避免把尚未排空的深队列确认为路由变化。
type drainSamples struct {
	since, stableSince int64
	low, anchor        time.Duration
	count              int
}

func (d *drainSamples) observe(s rttReading, span time.Duration) bool {
	tolerance := min(4*time.Millisecond, max(time.Millisecond, s.minRTT/50))
	if d.count == 0 {
		d.since = s.sampledAt
		d.low = s.latest
	}
	d.low = min(d.low, s.latest)
	if d.count == 0 || d.low+tolerance < d.anchor {
		d.anchor = d.low
		d.stableSince = s.sampledAt
		d.count = 0
	}
	d.count++
	return d.count >= 3 && s.sampledAt-d.since >= int64(span) &&
		s.sampledAt-d.stableSince >= int64(span/2) && s.latest <= d.low+tolerance
}

type pathProbe struct {
	lastSeq                              uint64
	referenceMin                         time.Duration
	initialFlightRate                    float64
	unverified                           bool
	queueSince, severeSince, lossSince   int64
	unverifiedSince, lastCheck, lastExit int64
	deadline                             int64
	idle, drained                        drainSamples
}

func (p *pathProbe) active() bool { return p.deadline != 0 }

// 若首个 RTT 已在满载下测得，等第一轮交付后再判断是否起步超发。
// 无明显排队时按有效字节比较。有排队时损失可能来自溢出，不能
// 将这部分也算作随机损失，否则浅队列被灌满后会漏掉复测。
func (p *pathProbe) checkInitialFlight(goodput, loss float64, q queueEstimate) {
	rate := p.initialFlightRate
	if q.delay < q.target {
		rate *= 1 - loss
	}
	if rate > 1.5*goodput {
		p.unverified = true
	}
	p.initialFlightRate = 0
}

func (p *pathProbe) target(bdp float64, mtu, maxCwnd int) int {
	frac := 0.5
	if p.unverified {
		frac = 0.25
	}
	return min(maxCwnd, max(4*mtu, int(bdp*frac)))
}

func sustained(since *int64, condition bool, now int64, duration time.Duration) bool {
	if !condition {
		*since = 0
		return false
	}
	if *since == 0 {
		*since = now
	}
	return now-*since >= int64(duration)
}

func (p *pathProbe) resetTimers(now int64) {
	p.lastCheck = now
	p.queueSince, p.severeSince, p.lossSince, p.unverifiedSince = 0, 0, 0, 0
}

// update 只在新 RTT 上作路径判断。到达硬期限也会退出，但不采信超时样本。
func (p *pathProbe) update(stats *RTTStats, s *rttReading, now int64, acked, flight, target, mtu int, limited bool, loss float64) {
	if p.active() && now >= p.deadline {
		p.finish(now)
		return
	}
	if acked == 0 || s.sampledAt != now || s.seq <= p.lastSeq {
		return
	}
	p.lastSeq = s.seq
	// 与首个或上次排空确认的基线比较。路由变近时，新旧路径 ACK
	// 可能交错到达，逐个比较相邻样本会漏掉累计降幅。
	shorter := !limited && p.referenceMin > 0 && s.minRTT*100 < p.referenceMin*88
	newDrop := shorter && !p.unverified
	if p.referenceMin == 0 {
		p.lastCheck = now
		p.referenceMin = s.minRTT
		if !limited {
			p.initialFlightRate = float64(flight) / s.minRTT.Seconds()
		}
	} else if shorter {
		p.unverified = true
	}
	span := max(180*time.Millisecond, s.srtt)
	if p.active() {
		if flight > target+2*mtu {
			p.drained = drainSamples{}
		} else if p.drained.observe(*s, span) {
			p.confirm(stats, s, p.drained.low)
			p.finish(now)
		}
		return
	}

	// 单次 ACK 后在途量很小也可能是刚发完一批，空闲刷新同样需要稳定样本。
	const maxAge = 10 * time.Second
	age := time.Duration(now - s.minAt)
	if limited && flight <= 16*mtu && age+span >= maxAge {
		if now-p.idle.since > int64(2*span) {
			p.idle = drainSamples{}
		}
		if p.idle.observe(*s, span) && age >= maxAge {
			p.confirm(stats, s, p.idle.low)
			p.resetTimers(now)
			p.idle = drainSamples{}
		}
	} else {
		p.idle = drainSamples{}
	}
	q := s.queue()
	farther := sustained(&p.severeSince, q.delay >= 75*time.Millisecond, now, 1500*time.Millisecond)
	needsCheck := sustained(&p.unverifiedSince, p.unverified, now, 250*time.Millisecond)
	standing := sustained(&p.queueSince, q.delay > q.target, now, 2*time.Second)
	highLoss := sustained(&p.lossSince, loss >= 0.25, now, 2*time.Second)
	if limited {
		return
	}
	// 高丢包本身不足以否定基线。常规核验与路由突变的冷却分开计算。
	periodic := (standing || highLoss) && now-p.lastCheck >= int64(15*time.Second)
	fast := farther && (p.lastExit == 0 || now-p.lastExit >= int64(3*time.Second))
	// 新基线又出现明显下降时立即核验。超时后再次验证同一个
	// 尚未确认的基线，仍遵守冷却时间。
	recheck := newDrop || (needsCheck && (p.lastExit == 0 || now-p.lastExit >= int64(time.Second)))
	if periodic || fast || recheck {
		p.deadline = now + int64(max(600*time.Millisecond, 4*s.srtt))
	}
}

func (p *pathProbe) confirm(stats *RTTStats, s *rttReading, low time.Duration) {
	if !stats.confirmMin(*s, low) {
		return
	}
	s.minRTT, p.referenceMin = low, low
	p.unverified = false
}

func (p *pathProbe) finish(now int64) {
	p.resetTimers(now)
	p.deadline = 0
	p.lastExit = now
	p.drained = drainSamples{}
}
