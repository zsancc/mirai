package udpproto

import "time"

// lossProbe 测量降速后仍然存在的背景损失。浅队列可能在低于
// 排队目标时就开始丢包，不能把这部分溢出也当成随机损失补偿。
type lossProbe struct {
	sampleAt, until, next, measuredAt int64
	acked, lost                       int64
	pace, residual                    float64
}

func (p *lossProbe) active() bool { return p.until != 0 }

func (p *lossProbe) update(now int64, rtt time.Duration, acked, lost, mtu int, rate, loss float64, canStart bool) {
	if p.active() {
		if now < p.sampleAt {
			return
		}
		// 超过一个反馈周期未完成，旧样本不能与恢复后的流量混算。
		if now-p.until > int64(rtt) {
			p.until = 0
			return
		}
		p.acked += int64(acked)
		p.lost += int64(lost)
		if now < p.until {
			return
		}
		// 高带宽下零散反馈也能凑足八包。按实际探测速率校验样本覆盖，
		// 避免根据不完整的判丢和确认推高补偿上限。
		volume := p.acked + p.lost
		expected := p.pace * time.Duration(p.until-p.sampleAt).Seconds()
		if p.acked > 0 && volume >= int64(8*mtu) && float64(volume) >= expected*0.50 {
			p.residual = float64(p.lost) / float64(volume)
			p.measuredAt = now
		}
		p.until = 0
		p.next = now + int64(max(3*time.Second, 12*rtt))
		return
	}
	// 随机损失消失后，自身溢出可能让总损失率保持不变，需定期复核。
	const excess = 0.06
	if !canStart || now < p.next || rate <= 0 || loss <= excess {
		return
	}
	if loss <= p.residual+excess && now-p.measuredAt < int64(15*time.Second) {
		return
	}

	// 以近期有效交付率为上界，先让降速前的 ACK 和判丢反馈返回。
	p.pace = rate * 0.85
	p.sampleAt = now + int64(rtt+rtt/2)
	// 窄带下给出约 12 个包的采样时间，避免极低速率无限延长探测。
	span := time.Duration(min(1.0, float64(12*mtu)/p.pace) * float64(time.Second))
	p.until = p.sampleAt + int64(max(rtt, 100*time.Millisecond, span))
	p.acked, p.lost = 0, 0
}

func (p *lossProbe) compensated(loss float64) float64 {
	if p.measuredAt != 0 {
		return min(loss, p.residual)
	}
	return loss
}
