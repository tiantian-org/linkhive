package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// ExportProfile builds a portable configuration bundle without credentials.
func (s *Store) ExportProfile() Profile {
	s.mu.RLock()
	state := s.state
	s.mu.RUnlock()

	profile := Profile{
		Kind:        ProfileKind,
		Version:     Version,
		ExportedAt:  time.Now().UTC().Format(time.RFC3339),
		Instances:   []ProfileInstance{},
		ManualRules: []ProfileRule{},
		Settings: ProfileSettings{
			PacPort:     state.Settings.PacPort,
			ExtraDirect: state.Settings.ExtraDirect,
		},
		Note: "不含密码、设备特征码和会话；导入后需在本机重新填写密码/提取特征码。",
	}
	if profile.Settings.ExtraDirect == nil {
		profile.Settings.ExtraDirect = []string{}
	}
	for _, inst := range state.Instances {
		profile.Instances = append(profile.Instances, ProfileInstance{
			ID:             inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			AutoStart:      inst.AutoStart,
			Protocol:       inst.Protocol,
			Server:         inst.Server,
			ServerPort:     inst.ServerPort,
			Username:       inst.Username,
			SocksPort:      inst.SocksPort,
			HTTPPort:       inst.HTTPPort,
			Priority:       inst.Priority,
			ExtraRoutes:    inst.ExtraRoutes,
			Forwards:       inst.Forwards,
			BindInterface:  inst.BindInterface,
			LoginDomain:    inst.LoginDomain,
			AuthType:       inst.AuthType,
			ClientDataFile: inst.ClientDataFile,
			Notes:          inst.Notes,
		})
	}
	for _, rule := range state.ManualRules {
		targetName := ""
		if rule.TargetID == "DIRECT" {
			targetName = "DIRECT"
		} else {
			for _, inst := range state.Instances {
				if inst.ID == rule.TargetID {
					targetName = inst.Name
					break
				}
			}
		}
		profile.ManualRules = append(profile.ManualRules, ProfileRule{
			ID:         rule.ID,
			Kind:       rule.Kind,
			Value:      rule.Value,
			TargetID:   rule.TargetID,
			TargetName: targetName,
			ProxyType:  rule.ProxyType,
			Note:       rule.Note,
		})
	}
	return profile
}

// ImportProfile merges a configuration bundle into the store and returns the
// number of added instances.
func (s *Store) ImportProfile(profile Profile) (int, error) {
	if profile.Kind != ProfileKind || profile.Instances == nil {
		return 0, fmt.Errorf("不是有效的配置包文件")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	added := 0
	for _, raw := range profile.Instances {
		inst := NormalizeInstance(profileInstanceToMap(raw))
		inst.ID = NewID()
		if inst.ClientDataFile != "" {
			inst.ClientDataFile = filepath.Join(s.dir, "atrust", inst.ID+".json")
		}
		duplicate := false
		for _, existing := range s.state.Instances {
			if existing.Name == inst.Name && existing.Server == inst.Server {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		s.state.Instances = append(s.state.Instances, inst)
		added++
	}

	knownNames := map[string]string{}
	for _, inst := range s.state.Instances {
		knownNames[inst.Name] = inst.ID
	}
	for _, rule := range profile.ManualRules {
		if rule.Value == "" && rule.Kind == "" {
			continue
		}
		target := ""
		if rule.TargetID == "DIRECT" {
			target = "DIRECT"
		} else {
			target = knownNames[rule.TargetName]
		}
		if target == "" {
			continue
		}
		kind := "cidr"
		if rule.Kind == "domain" {
			kind = "domain"
		}
		proxyType := "http"
		if rule.ProxyType == "socks5" {
			proxyType = "socks5"
		}
		s.state.ManualRules = append(s.state.ManualRules, ManualRule{
			ID:        NewID(),
			Kind:      kind,
			Value:     strings.TrimSpace(rule.Value),
			TargetID:  target,
			ProxyType: proxyType,
			Note:      rule.Note,
		})
	}
	if err := s.saveLocked(); err != nil {
		return added, err
	}
	return added, nil
}

// profileInstanceToMap converts an exported instance back into a raw map.
func profileInstanceToMap(inst ProfileInstance) map[string]any {
	return map[string]any{
		"id":             inst.ID,
		"name":           inst.Name,
		"enabled":        inst.Enabled,
		"autoStart":      inst.AutoStart,
		"protocol":       inst.Protocol,
		"server":         inst.Server,
		"serverPort":     inst.ServerPort,
		"username":       inst.Username,
		"socksPort":      inst.SocksPort,
		"httpPort":       inst.HTTPPort,
		"priority":       inst.Priority,
		"extraRoutes":    inst.ExtraRoutes,
		"forwards":       inst.Forwards,
		"bindInterface":  inst.BindInterface,
		"loginDomain":    inst.LoginDomain,
		"authType":       inst.AuthType,
		"clientDataFile": inst.ClientDataFile,
		"notes":          inst.Notes,
	}
}
