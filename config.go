package quic

import (
	"fmt"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/quicvarint"
)

// Clone clones a Config.
func (c *Config) Clone() *Config {
	copy := *c
	return &copy
}

func (c *Config) handshakeTimeout() time.Duration {
	return 2 * c.HandshakeIdleTimeout
}

func (c *Config) maxRetryTokenAge() time.Duration {
	return c.handshakeTimeout()
}

func (c *Config) initialPacketSize() protocol.ByteCount {
	if c.InitialPacketSize == 0 {
		return protocol.InitialPacketSize
	}
	return protocol.ByteCount(c.InitialPacketSize)
}

func validateConfig(config *Config) error {
	if config == nil {
		return nil
	}
	const maxStreams = 1 << 60
	if config.MaxIncomingStreams > maxStreams {
		config.MaxIncomingStreams = maxStreams
	}
	if config.MaxIncomingUniStreams > maxStreams {
		config.MaxIncomingUniStreams = maxStreams
	}
	if config.MaxStreamReceiveWindow > quicvarint.Max {
		config.MaxStreamReceiveWindow = quicvarint.Max
	}
	if config.MaxConnectionReceiveWindow > quicvarint.Max {
		config.MaxConnectionReceiveWindow = quicvarint.Max
	}
	if config.InitialPacketSize > 0 && config.InitialPacketSize < protocol.MinInitialPacketSize {
		config.InitialPacketSize = protocol.MinInitialPacketSize
	}
	if config.InitialPacketSize > protocol.MaxPacketBufferSize {
		config.InitialPacketSize = protocol.MaxPacketBufferSize
	}
	// check that all QUIC versions are actually supported
	for _, v := range config.Versions {
		if !protocol.IsValidVersion(v) {
			return fmt.Errorf("invalid QUIC version: %s", v)
		}
	}
	return nil
}

// populateConfig populates fields in the quic.Config with their default values, if none are set
// it may be called with nil
// InitialPacketSize keeps zero to distinguish the default from an explicit packet-size floor.
func populateConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	versions := config.Versions
	if len(versions) == 0 {
		versions = protocol.SupportedVersions
	}
	handshakeIdleTimeout := protocol.DefaultHandshakeIdleTimeout
	if config.HandshakeIdleTimeout != 0 {
		handshakeIdleTimeout = config.HandshakeIdleTimeout
	}
	idleTimeout := protocol.DefaultIdleTimeout
	if config.MaxIdleTimeout != 0 {
		idleTimeout = config.MaxIdleTimeout
	}
	initialStreamReceiveWindow := config.InitialStreamReceiveWindow
	if initialStreamReceiveWindow == 0 {
		initialStreamReceiveWindow = protocol.DefaultInitialMaxStreamData
	}
	maxStreamReceiveWindow := config.MaxStreamReceiveWindow
	if maxStreamReceiveWindow == 0 {
		maxStreamReceiveWindow = protocol.DefaultMaxReceiveStreamFlowControlWindow
	}
	initialConnectionReceiveWindow := config.InitialConnectionReceiveWindow
	if initialConnectionReceiveWindow == 0 {
		initialConnectionReceiveWindow = protocol.DefaultInitialMaxData
	}
	maxConnectionReceiveWindow := config.MaxConnectionReceiveWindow
	if maxConnectionReceiveWindow == 0 {
		maxConnectionReceiveWindow = protocol.DefaultMaxReceiveConnectionFlowControlWindow
	}
	maxIncomingStreams := config.MaxIncomingStreams
	if maxIncomingStreams == 0 {
		maxIncomingStreams = protocol.DefaultMaxIncomingStreams
	} else if maxIncomingStreams < 0 {
		maxIncomingStreams = 0
	}
	maxIncomingUniStreams := config.MaxIncomingUniStreams
	if maxIncomingUniStreams == 0 {
		maxIncomingUniStreams = protocol.DefaultMaxIncomingUniStreams
	} else if maxIncomingUniStreams < 0 {
		maxIncomingUniStreams = 0
	}
	return &Config{
		GetConfigForClient:               config.GetConfigForClient,
		Versions:                         versions,
		HandshakeIdleTimeout:             handshakeIdleTimeout,
		MaxIdleTimeout:                   idleTimeout,
		KeepAlivePeriod:                  config.KeepAlivePeriod,
		InitialStreamReceiveWindow:       initialStreamReceiveWindow,
		MaxStreamReceiveWindow:           maxStreamReceiveWindow,
		InitialConnectionReceiveWindow:   initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:       maxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:    config.AllowConnectionWindowIncrease,
		MaxIncomingStreams:               maxIncomingStreams,
		MaxIncomingUniStreams:            maxIncomingUniStreams,
		RequireStreamCreditRelease:       config.RequireStreamCreditRelease,
		TokenStore:                       config.TokenStore,
		EnableDatagrams:                  config.EnableDatagrams,
		OmitMaxDatagramFrameSize:         config.OmitMaxDatagramFrameSize,
		AssumePeerMaxDatagramFrameSize:   config.AssumePeerMaxDatagramFrameSize,
		InitialPacketSize:                config.InitialPacketSize,
		InitialPacketSizeCeiling:         config.InitialPacketSizeCeiling,
		DisablePathMTUDiscovery:          config.DisablePathMTUDiscovery,
		EnableStreamResetPartialDelivery: config.EnableStreamResetPartialDelivery,
		Allow0RTT:                        config.Allow0RTT,
		Tracer:                           config.Tracer,
		MaxDatagramFrameSize:             config.MaxDatagramFrameSize,
		DisablePathManager:               config.DisablePathManager,
		ChromeParrot:                     config.ChromeParrot,
	}
}

// clampToInitialPacketSizeCeiling lowers packetSize to ceiling when a ceiling is
// set and the size exceeds it, and returns packetSize unchanged otherwise.
//
// It never RAISES a size: the ceiling states what the path can carry, so a size
// already below it is what the caller asked for and is none of this function's
// business.
// effectiveInitialPacketSize applies the ceiling to an already-resolved preference.
//
// The caller must resolve every override first (defaults, then ChromeParrot): the ceiling is a
// constraint on the final size, not a value that competes with them.
func (c *Config) effectiveInitialPacketSize(resolved uint16) uint16 {
	return clampToInitialPacketSizeCeiling(resolved, c.InitialPacketSizeCeiling)
}

// applyInitialPacketSizeCeiling lowers InitialPacketSize to the ceiling, when one is set.
//
// This is the one place the ordering lives. It must run AFTER every override, the ChromeParrot
// fingerprint block included: leaving it out of that path is exactly how the ceiling was silently
// discarded for the configuration hysteria2 uses by default, which runs ChromeParrot.
//
// Transport.dial calls this. Tests must call it too rather than reproducing the order themselves -
// a test that re-derives the ordering cannot fail when production stops honouring it.
// config_ceiling_wire_test.go measures the result on a real socket.
func (c *Config) applyInitialPacketSizeCeiling() {
	if c.InitialPacketSizeCeiling == 0 {
		return
	}
	c.InitialPacketSize = c.effectiveInitialPacketSize(uint16(c.initialPacketSize()))
}

// prepareServerConfig resolves defaults and applies the same hard path
// ceiling that Transport.dial applies after its fingerprint overrides.
// Servers have no dial-time fingerprint override, so this is the final
// preference resolution for both the listener's config and per-client
// GetConfigForClient configs.
func prepareServerConfig(config *Config) *Config {
	config = populateConfig(config)
	config.applyInitialPacketSizeCeiling()
	return config
}

func clampToInitialPacketSizeCeiling(packetSize uint16, ceiling uint16) uint16 {
	if ceiling == 0 || packetSize <= ceiling {
		return packetSize
	}
	return ceiling
}

// maxGrowablePacketSize returns the largest packet size path MTU discovery may
// grow to: the peer's advertised limit, lowered by this connection's ceiling when
// one is set.
//
// MTU discovery probes upward from the initial packet size towards the peer's
// max_udp_payload_size, so without this a connection carrying a ceiling would obey
// it for the first flight and then grow past it during the handshake - measured at
// 1232 -> 1438 on a real loopback path. The ceiling is a property of the path the
// connection runs over, and the path does not change because the peer is willing
// to receive more.
func (c *Config) maxGrowablePacketSize(peerLimit protocol.ByteCount) protocol.ByteCount {
	if c.InitialPacketSizeCeiling != 0 && protocol.ByteCount(c.InitialPacketSizeCeiling) < peerLimit {
		return protocol.ByteCount(c.InitialPacketSizeCeiling)
	}
	return peerLimit
}
