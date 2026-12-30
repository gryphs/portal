// Package service manages only the Portal-owned binary and systemd unit.
// The service runs as a dynamic, unprivileged user. The root-owned master
// key is made available via a private systemd credential.
package service

import (
	"fmt"
	"strings"

	"portal/internal/remote"
	"portal/internal/transport"
)

const (
	Name     = "portal.service"
	Binary   = "/usr/local/bin/portal"
	Unit     = "/etc/systemd/system/portal.service"
	Data     = "/var/lib/portal"
	Key      = "/etc/portal/master.key"
	Manifest = "/etc/portal/installation.json"
)

type Config struct {
	Bind         string `json:"bind"`
	Networks     string `json:"networks"`
	Clients      string `json:"clients,omitempty"`
	ProxyDomains string `json:"proxyDomains,omitempty"`
}

func UnitContent(cfg Config) (string, error) {
	if _, err := transport.Address(cfg.Bind); err != nil {
		return "", err
	}
	networks, err := remote.ParsePolicy(cfg.Networks)
	if err != nil {
		return "", err
	}
	values := make([]string, len(networks.Networks))
	for i, p := range networks.Networks {
		values[i] = p.String()
	}
	web, err := transport.ParseIngress(cfg.Clients)
	if err != nil {
		return "", err
	}
	web, err = web.WithProxyDomains(cfg.ProxyDomains)
	if err != nil {
		return "", err
	}
	flags := ""
	if cfg.Bind != "" {
		flags += " --bind=" + cfg.Bind
	}
	if prefixes := web.Prefixes(); len(prefixes) > 0 {
		flags += " --web-cidr=" + strings.Join(prefixes, ",")
	}
	if names := web.ProxyDomains(); len(names) > 0 {
		flags += " --proxy-domain=" + strings.Join(names, ",")
	}
	if len(values) > 0 {
		flags += " --ssh-cidr=" + strings.Join(values, ",")
	}
	return fmt.Sprintf(`# Managed by Portal. Place local overrides in portal.service.d/.
[Unit]
Description=Portal Linux Operations
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=4

[Service]
Type=notify
ExecStart=%s serve --data-dir=%s --key-file=%%d/master.key%s
LoadCredential=master.key:%s
DynamicUser=yes
User=%s
StateDirectory=portal
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=5s
TimeoutStartSec=90s
TimeoutStopSec=30s
LimitCORE=0
LimitNOFILE=8192
TasksMax=512
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectClock=yes
ProtectProc=invisible
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`, Binary, Data, flags, Key, serviceUser), nil
}
