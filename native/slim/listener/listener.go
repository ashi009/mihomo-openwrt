package listener

import (
	"fmt"
	"sync"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
)

var (
	allowLan    = false
	bindAddress = "*"

	inboundListeners = map[string]C.InboundListener{}
	tunLister        *sing_tun.Listener

	inboundMux sync.Mutex
	tunMux     sync.Mutex

	LastTunConf  LC.Tun
	LastTuicConf LC.TuicServer
)

type Ports struct {
	Port              int    `json:"port"`
	SocksPort         int    `json:"socks-port"`
	RedirPort         int    `json:"redir-port"`
	TProxyPort        int    `json:"tproxy-port"`
	MixedPort         int    `json:"mixed-port"`
	ShadowSocksConfig string `json:"ss-config"`
	VmessConfig       string `json:"vmess-config"`
}

func GetTunConf() LC.Tun {
	if tunLister == nil {
		return LastTunConf
	}
	return tunLister.Config()
}

func GetTuicConf() LC.TuicServer {
	return LC.TuicServer{Enable: false}
}

func AllowLan() bool {
	return allowLan
}

func BindAddress() string {
	return bindAddress
}

func SetAllowLan(al bool) {
	allowLan = al
}

func SetBindAddress(host string) {
	bindAddress = host
}

func GetPorts() *Ports {
	return &Ports{}
}

func warnPortDisabled(name string, port int) {
	if port > 0 {
		log.Warnln("[Slim] %s listener (port %d) is disabled in this build; use tun", name, port)
	}
}

func ReCreateHTTP(port int, _ C.Tunnel) {
	warnPortDisabled("HTTP", port)
}

func ReCreateSocks(port int, _ C.Tunnel) {
	warnPortDisabled("SOCKS", port)
}

func ReCreateRedir(port int, _ C.Tunnel) {
	warnPortDisabled("Redir", port)
}

func ReCreateTProxy(port int, _ C.Tunnel) {
	warnPortDisabled("TProxy", port)
}

func ReCreateMixed(port int, _ C.Tunnel) {
	warnPortDisabled("Mixed", port)
}

func ReCreateShadowSocks(shadowSocksConfig string, _ C.Tunnel) {
	if shadowSocksConfig != "" {
		log.Warnln("[Slim] Shadowsocks server listener is disabled in this build; use tun")
	}
}

func ReCreateVmess(vmessConfig string, _ C.Tunnel) {
	if vmessConfig != "" {
		log.Warnln("[Slim] VMess server listener is disabled in this build; use tun")
	}
}

func ReCreateTuic(config LC.TuicServer, _ C.Tunnel) {
	if config.Enable {
		log.Warnln("[Slim] TUIC server listener is disabled in this build; use tun")
	}
}

func PatchTunnel(tunnels []LC.Tunnel, _ C.Tunnel) {
	if len(tunnels) > 0 {
		log.Warnln("[Slim] Tunnel listeners are disabled in this build")
	}
}

func ParseListener(mapping map[string]any) (C.InboundListener, error) {
	proxyType, existType := mapping["type"].(string)
	if !existType {
		return nil, fmt.Errorf("missing type")
	}
	return nil, fmt.Errorf("inbound listener type %q is disabled in this build; use top-level tun", proxyType)
}

func PatchInboundListeners(newListenerMap map[string]C.InboundListener, tunnel C.Tunnel, dropOld bool) {
	inboundMux.Lock()
	defer inboundMux.Unlock()

	for name, newListener := range newListenerMap {
		if oldListener, ok := inboundListeners[name]; ok {
			if !oldListener.Config().Equal(newListener.Config()) {
				_ = oldListener.Close()
			} else {
				continue
			}
		}
		if err := newListener.Listen(tunnel); err != nil {
			log.Errorln("Listener %s listen err: %s", name, err.Error())
			continue
		}
		inboundListeners[name] = newListener
	}

	if dropOld {
		for name, oldListener := range inboundListeners {
			if _, ok := newListenerMap[name]; !ok {
				_ = oldListener.Close()
				delete(inboundListeners, name)
			}
		}
	}
}

func ReCreateTun(tunConf LC.Tun, tunnel C.Tunnel) {
	tunConf.Sort()

	tunMux.Lock()
	defer func() {
		LastTunConf = tunConf
		tunMux.Unlock()
	}()

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start TUN listening error: %s", err.Error())
			tunConf.Enable = false
		}
	}()

	if tunConf.Equal(LastTunConf) {
		if tunLister != nil {
			tunLister.OnReload()
		}
		return
	}

	closeTunListener()

	if !tunConf.Enable {
		return
	}

	lister, err := sing_tun.New(tunConf, tunnel)
	if err != nil {
		return
	}
	tunLister = lister

	log.Infoln("[TUN] Tun adapter listening at: %s", tunLister.Address())
}

func closeTunListener() {
	if tunLister != nil {
		tunLister.Close()
		tunLister = nil
	}
}

func Cleanup() {
	closeTunListener()
}
