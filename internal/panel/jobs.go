package panel

import (
	"context"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/store"
)

// jobs runs the background work: usage, retention, geo files, updates, backups, certificates.
func (p *Panel) jobs(ctx context.Context) {
	usage := time.NewTicker(30 * time.Second)
	minute := time.NewTicker(time.Minute)
	defer usage.Stop()
	defer minute.Stop()
	// the first certificate check runs soon after start, so a new install gets its certificate
	// at once (the Layer 7 listener has port 80 by then and answers the challenge)
	lastPrune, lastRenew := time.Time{}, time.Now()
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			p.acme.renew(ctx)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			p.usage.flush()
			return
		case <-usage.C:
			p.usage.flush()
		case <-minute.C:
			now := time.Now()
			if now.Sub(lastPrune) > time.Hour {
				lastPrune = now
				if config.LoadGeneral(p.DB).Retention {
					if n, err := p.Logs.Prune(31); err != nil {
						p.Log.Warn("log retention failed", "comp", "logs", "err", err)
					} else if n > 0 {
						p.Log.Info("old logs deleted", "comp", "logs", "days", n)
					}
				}
			}
			p.geoJob(ctx)
			p.updateJob(ctx)
			p.backupJob(ctx)
			if now.Sub(lastRenew) >= time.Hour { // short-lived IP certificates last about 6 days
				lastRenew = now
				go p.acme.renew(ctx)
			}
		}
	}
}

func (p *Panel) geoJob(ctx context.Context) {
	g := config.LoadGeo(p.DB)
	if g.IntervalH <= 0 || time.Since(time.Unix(g.LastCheck, 0)) < time.Duration(g.IntervalH)*time.Hour {
		return
	}
	g.LastCheck = time.Now().Unix()
	p.DB.PutJSON(config.KeyGeo, g)
	go p.updateGeo(ctx, false)
}

// updateGeo downloads new geo files when there are any. The callback in Run reloads the rules.
func (p *Panel) updateGeo(ctx context.Context, force bool) (string, bool, error) {
	ver, changed, err := p.Geo.Update(ctx, force)
	if err != nil {
		p.Log.Warn("geo update failed", "comp", "geo", "err", err)
		return ver, false, err
	}
	if changed {
		p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Geo files updated", Details: "geosite.dat " + ver + ", geoip.dat " + ver})
	}
	return ver, changed, nil
}

func (p *Panel) updateJob(ctx context.Context) {
	u := config.LoadUpdate(p.DB)
	if !u.CheckDaily || time.Since(time.Unix(u.LastCheck, 0)) < 24*time.Hour {
		return
	}
	go p.checkUpdate(ctx)
}

func (p *Panel) backupJob(ctx context.Context) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled || !t.Backup || t.BackupIntervalH <= 0 || time.Since(time.Unix(t.LastBackup, 0)) < time.Duration(t.BackupIntervalH)*time.Hour {
		return
	}
	t.LastBackup = time.Now().Unix()
	p.DB.PutJSON(config.KeyTelegram, t)
	go func() {
		if err := p.sendBackup(ctx, "scheduled"); err != nil {
			p.Log.Warn("scheduled backup failed", "comp", "telegram", "err", err)
		}
	}()
}
