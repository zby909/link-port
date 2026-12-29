package desktop

import (
	"errors"
	"fmt"
)

// SetLaunchOnStartup serializes the entire OS/config transaction, including
// rollback. Never hold the app mutex during registry, LaunchAgent or disk I/O.
func (a *App) SetLaunchOnStartup(enabled bool) error {
	err := a.setLaunchOnStartup(enabled)
	if err != nil {
		a.logger.Logf("开机自启设置失败：%v", err)
	} else {
		a.logger.Logf("开机自启已设置为：%v", enabled)
	}
	a.notifySummary()
	return err
}

func (a *App) setLaunchOnStartup(enabled bool) error {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	if a.autostart == nil || !a.autostart.Supported() {
		return errors.New("当前系统不支持开机自启")
	}
	if a.cfgLoadErr != nil {
		return fmt.Errorf("无法更新本机配置：%w", a.cfgLoadErr)
	}
	prev, err := a.autostart.Enabled()
	if err != nil {
		return fmt.Errorf("读取开机自启状态失败：%w", err)
	}
	a.mu.Lock()
	next := a.cfg.Clone()
	a.mu.Unlock()
	if err := a.autostart.SetEnabled(enabled); err != nil {
		return fmt.Errorf("更新开机自启失败：%w", err)
	}
	if next.LaunchOnStartup == enabled {
		return nil
	}
	next.LaunchOnStartup = enabled
	if err := saveConfig(a.cfgPath, next); err != nil {
		result := fmt.Errorf("保存本机配置失败：%w", err)
		if rollback := a.autostart.SetEnabled(prev); rollback != nil {
			result = errors.Join(result, fmt.Errorf("回滚系统自启状态失败：%w", rollback))
		}
		// Directory sync can fail *after* atomic rename. Restore the prior
		// preference in that case, without rewriting an unreadable config.
		if disk, readErr := loadConfigStrict(a.cfgPath); readErr == nil && disk.LaunchOnStartup == enabled {
			disk.LaunchOnStartup = !enabled
			if rollback := saveConfig(a.cfgPath, disk); rollback != nil {
				result = errors.Join(result, fmt.Errorf("回滚本机配置失败：%w", rollback))
			}
		}
		return result
	}
	a.mu.Lock()
	a.cfg = next
	a.mu.Unlock()
	return nil
}
