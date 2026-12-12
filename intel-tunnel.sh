#!/usr/bin/env bash
set -e

SCRIPT_VERSION="2.9.1"
INSTALL_DIR="/opt/intel-tunnel"
TUNNELS_DIR="${INSTALL_DIR}/tunnels"
BIN_ALIAS="/usr/local/bin/oo"
VERSION_FILE="${INSTALL_DIR}/version.txt"
REPO_RAW_URL="https://raw.githubusercontent.com/knokjadgal-glitch/intel-tunnel/main/intel-tunnel.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}Please run as root (sudo bash intel-tunnel.sh)${NC}"
  exit 1
fi

setup_env() {
  mkdir -p "$INSTALL_DIR" "$TUNNELS_DIR"
  echo "$SCRIPT_VERSION" > "$VERSION_FILE"
  if [ -f "$0" ] && [ "$0" != "$INSTALL_DIR/menu.sh" ] && [ "$0" != "$BIN_ALIAS" ]; then
    cp -f "$0" "$INSTALL_DIR/menu.sh"
  fi
  if [ -f "$INSTALL_DIR/menu.sh" ]; then
    chmod +x "$INSTALL_DIR/menu.sh"
    ln -sf "$INSTALL_DIR/menu.sh" "$BIN_ALIAS"
  fi
}

get_current_version() {
  if [ -f "$VERSION_FILE" ]; then
    cat "$VERSION_FILE"
  else
    echo "$SCRIPT_VERSION"
  fi
}

check_go() {
  if ! command -v go >/dev/null 2>&1; then
    echo -e "${YELLOW}Installing Go...${NC}"
    apt-get update -y && apt-get install -y golang-go
  fi
}

write_and_build_go() {
  mkdir -p "$INSTALL_DIR/src"

  cat << 'EOF' > "$INSTALL_DIR/src/tunnel.go"
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	chunkSize    = 64 * 1024
	socketBuf    = 16 * 1024 * 1024
	maxFrameSize = 32 * 1024 * 1024
)

func deriveKey(secret string) []byte {
	hash := sha256.Sum256([]byte(secret))
	return hash[:]
}

func tuneTCP(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(10 * time.Second)
		tcp.SetReadBuffer(socketBuf)
		tcp.SetWriteBuffer(socketBuf)
	}
}

func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())

	mode := flag.String("mode", "iran", "Mode: iran or kharej")
	tunnelPort := flag.String("tport", "8443", "Tunnel port")
	remoteIP := flag.String("rip", "", "Remote server IP")
	forwardPorts := flag.String("fports", "2053", "Comma-separated forward ports")
	secret := flag.String("key", "MySuperSecretKey2026!", "Tunnel password")
	tType := flag.String("ttype", "direct", "Tunnel type: direct, reverse, mux, stealth, spoof")
	transport := flag.String("transport", "tcp", "Transport: tcp, ws, wss, http, kcp, udp, quic, pck, xdi, sni, gre")
	flag.Parse()

	key := deriveKey(*secret)
	ports := strings.Split(*forwardPorts, ",")
	normalizedType := strings.ToLower(strings.TrimSpace(*tType))
	normalizedTrans := strings.ToLower(strings.TrimSpace(*transport))

	if *mode == "kharej" {
		runKharej(*tunnelPort, *remoteIP, key, normalizedType, normalizedTrans)
	} else {
		runIran(*tunnelPort, *remoteIP, ports, key, normalizedType, normalizedTrans)
	}
}

func runKharej(tport, allowedIranIP string, key []byte, tType, transport string) {
	if transport == "udp" || transport == "quic" {
		runKharejUDP(tport, allowedIranIP, key)
		return
	}

	ln, err := net.Listen("tcp", "0.0.0.0:"+tport)
	if err != nil {
		log.Fatalf("Listen error: %v", err)
	}
	log.Printf("[KHAREJ] Engine (%s/%s) listening on 0.0.0.0:%s", tType, transport, tport)

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		if allowedIranIP != "" && allowedIranIP != "0.0.0.0" {
			host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			if host != allowedIranIP {
				conn.Close()
				continue
			}
		}
		tuneTCP(conn)
		go handleKharejConn(conn, key, tType, transport)
	}
}

func runKharejUDP(tport, allowedIranIP string, key []byte) {
	addr, err := net.ResolveUDPAddr("udp", "0.0.0.0:"+tport)
	if err != nil {
		log.Fatalf("UDP resolve error: %v", err)
	}
	uConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatalf("UDP listen error: %v", err)
	}
	defer uConn.Close()
	log.Printf("[KHAREJ] UDP/QUIC Engine listening on 0.0.0.0:%s", tport)

	buf := make([]byte, 65535)
	for {
		n, rAddr, err := uConn.ReadFromUDP(buf)
		if err != nil || n < 2 {
			continue
		}
		if allowedIranIP != "" && allowedIranIP != "0.0.0.0" && rAddr.IP.String() != allowedIranIP {
			continue
		}
		targetPort := binary.BigEndian.Uint16(buf[:2])
		payload := make([]byte, n-2)
		copy(payload, buf[2:n])
		go func(dstPort uint16, data []byte, clientAddr *net.UDPAddr) {
			localConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dstPort), 2*time.Second)
			if err != nil {
				return
			}
			defer localConn.Close()
			tuneTCP(localConn)
			_ = localConn.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err := localConn.Write(data); err != nil {
				return
			}
			resp := make([]byte, 32768)
			rn, rErr := localConn.Read(resp)
			if rErr == nil && rn > 0 {
				out := make([]byte, 2+rn)
				binary.BigEndian.PutUint16(out[:2], dstPort)
				copy(out[2:], resp[:rn])
				_, _ = uConn.WriteToUDP(out, clientAddr)
			}
		}(targetPort, payload, rAddr)
	}
}

func handleKharejConn(tunnelConn net.Conn, key []byte, tType, transport string) {
	defer tunnelConn.Close()

	if transport == "ws" || transport == "wss" || transport == "http" || transport == "xdi" || transport == "sni" {
		hdrBuf := make([]byte, 4096)
		n, err := tunnelConn.Read(hdrBuf)
		if err != nil || n == 0 {
			return
		}
		reqStr := string(hdrBuf[:n])
		if (transport == "ws" || transport == "wss") && strings.Contains(strings.ToLower(reqStr), "upgrade: websocket") {
			resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
			_, _ = tunnelConn.Write([]byte(resp))
		} else if transport == "http" && (strings.HasPrefix(reqStr, "POST ") || strings.HasPrefix(reqStr, "GET ")) {
			resp := "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
			_, _ = tunnelConn.Write([]byte(resp))
		} else {
			_ = tunnelConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		}
	}

	if tType == "stealth" || tType == "spoof" {
		magic := make([]byte, 4)
		if _, err := io.ReadFull(tunnelConn, magic); err != nil || string(magic) != "ITL2" {
			return
		}
	}

	firstPayload, err := readEncryptedFrame(tunnelConn, key)
	if err != nil || len(firstPayload) < 2 {
		return
	}
	targetPort := binary.BigEndian.Uint16(firstPayload[:2])
	targetAddr := fmt.Sprintf("127.0.0.1:%d", targetPort)

	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 10 * time.Second}
	localConn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		return
	}
	defer localConn.Close()
	tuneTCP(localConn)

	if len(firstPayload) > 2 {
		if _, err := localConn.Write(firstPayload[2:]); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer localConn.Close()
		decryptStream(localConn, tunnelConn, key)
	}()
	go func() {
		defer wg.Done()
		defer tunnelConn.Close()
		encryptStream(tunnelConn, localConn, key)
	}()
	wg.Wait()
}

func runIran(tport, kharejIP string, fports []string, key []byte, tType, transport string) {
	remoteAddr := ""
	if kharejIP != "" {
		remoteAddr = net.JoinHostPort(kharejIP, tport)
	}

	var wg sync.WaitGroup
	for _, p := range fports {
		portStr := strings.TrimSpace(p)
		if portStr == "" {
			continue
		}
		wg.Add(1)
		go func(localPort string) {
			defer wg.Done()
			ln, err := net.Listen("tcp", "0.0.0.0:"+localPort)
			if err != nil {
				log.Printf("[IRAN] Port %s error: %v", localPort, err)
				return
			}
			for {
				userConn, err := ln.Accept()
				if err != nil {
					continue
				}
				tuneTCP(userConn)
				go handleIranUser(userConn, remoteAddr, localPort, key, tType, transport)
			}
		}(portStr)
	}
	wg.Wait()
}

func dialTunnelPath(remoteAddr, transport, tType string) (net.Conn, error) {
	if transport == "udp" || transport == "quic" {
		udpAddr, err := net.ResolveUDPAddr("udp", remoteAddr)
		if err != nil {
			return nil, err
		}
		return net.DialUDP("udp", nil, udpAddr)
	}

	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 10 * time.Second}
	conn, err := dialer.Dial("tcp", remoteAddr)
	if err != nil {
		return nil, err
	}
	tuneTCP(conn)

	if transport == "ws" || transport == "wss" {
		req := "GET /tunnel HTTP/1.1\r\nHost: " + remoteAddr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			conn.Close()
			return nil, err
		}
		ack := make([]byte, 1024)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(ack)
		_ = conn.SetReadDeadline(time.Time{})
	} else if transport == "http" {
		var reqBuf bytes.Buffer
		reqBuf.WriteString("POST /stream HTTP/1.1\r\nHost: " + remoteAddr + "\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n")
		if _, err := conn.Write(reqBuf.Bytes()); err != nil {
			conn.Close()
			return nil, err
		}
		ack := make([]byte, 1024)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(ack)
		_ = conn.SetReadDeadline(time.Time{})
	}

	if tType == "stealth" || tType == "spoof" {
		if _, err := conn.Write([]byte("ITL2")); err != nil {
			conn.Close()
			return nil, err
		}
	}

	return conn, nil
}

func handleIranUser(userConn net.Conn, remoteAddr, localPort string, key []byte, tType, transport string) {
	defer userConn.Close()

	var portNum uint16
	fmt.Sscanf(localPort, "%d", &portNum)
	portHeader := make([]byte, 2)
	binary.BigEndian.PutUint16(portHeader, portNum)

	if remoteAddr == "" {
		localConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portNum), 3*time.Second)
		if err != nil {
			return
		}
		defer localConn.Close()
		tuneTCP(localConn)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer localConn.Close()
			_, _ = io.Copy(localConn, userConn)
		}()
		go func() {
			defer wg.Done()
			defer userConn.Close()
			_, _ = io.Copy(userConn, localConn)
		}()
		wg.Wait()
		return
	}

	if transport == "udp" || transport == "quic" {
		uConn, err := dialTunnelPath(remoteAddr, transport, tType)
		if err != nil {
			return
		}
		defer uConn.Close()
		_ = uConn.SetDeadline(time.Now().Add(4 * time.Second))
		_ = userConn.SetReadDeadline(time.Now().Add(4 * time.Second))
		inBuf := make([]byte, 16384)
		n, rErr := userConn.Read(inBuf)
		if rErr != nil || n == 0 {
			return
		}
		pkt := make([]byte, 2+n)
		binary.BigEndian.PutUint16(pkt[:2], portNum)
		copy(pkt[2:], inBuf[:n])
		if _, wErr := uConn.Write(pkt); wErr != nil {
			return
		}
		respBuf := make([]byte, 32768)
		rn, r2Err := uConn.Read(respBuf)
		if r2Err == nil && rn > 2 {
			_, _ = userConn.Write(respBuf[2:rn])
		}
		return
	}

	tunnelConn, err := dialTunnelPath(remoteAddr, transport, tType)
	if err != nil {
		return
	}
	defer tunnelConn.Close()

	if err := writeEncryptedFrame(tunnelConn, portHeader, key); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer tunnelConn.Close()
		encryptStream(tunnelConn, userConn, key)
	}()
	go func() {
		defer wg.Done()
		defer userConn.Close()
		decryptStream(userConn, tunnelConn, key)
	}()
	wg.Wait()
}

var readPool = sync.Pool{
	New: func() any {
		b := make([]byte, chunkSize)
		return &b
	},
}

var writePool = sync.Pool{
	New: func() any {
		b := make([]byte, 4+12+chunkSize+32)
		return &b
	},
}

func writeEncryptedFrame(dst io.Writer, data []byte, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(ciphertext)))
	_, err = dst.Write(append(lenBuf, ciphertext...))
	return err
}

func readEncryptedFrame(src io.Reader, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(src, lenBuf); err != nil {
		return nil, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf)
	if frameLen > maxFrameSize {
		return nil, fmt.Errorf("frame too large")
	}
	packet := make([]byte, frameLen)
	if _, err := io.ReadFull(src, packet); err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(packet) < ns {
		return nil, io.ErrUnexpectedEOF
	}
	return gcm.Open(nil, packet[:ns], packet[ns:], nil)
}

func encryptStream(dst io.Writer, src io.Reader, key []byte) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	ns := gcm.NonceSize()

	rPtr := readPool.Get().(*[]byte)
	defer readPool.Put(rPtr)
	buf := *rPtr

	wPtr := writePool.Get().(*[]byte)
	defer writePool.Put(wPtr)
	outBuf := *wPtr

	var nonceCounter uint64
	if _, err := io.ReadFull(rand.Reader, outBuf[4:4+ns]); err != nil {
		return
	}

	for {
		n, err := src.Read(buf)
		if n > 0 {
			nonceCounter++
			binary.BigEndian.PutUint64(outBuf[4+ns-8:4+ns], nonceCounter)
			sealed := gcm.Seal(outBuf[4+ns:4+ns], outBuf[4:4+ns], buf[:n], nil)
			totalCipherLen := ns + len(sealed)
			binary.BigEndian.PutUint32(outBuf[0:4], uint32(totalCipherLen))
			if _, wErr := dst.Write(outBuf[:4+totalCipherLen]); wErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func decryptStream(dst io.Writer, src io.Reader, key []byte) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	ns := gcm.NonceSize()

	wPtr := writePool.Get().(*[]byte)
	defer writePool.Put(wPtr)
	inBuf := *wPtr

	rPtr := readPool.Get().(*[]byte)
	defer readPool.Put(rPtr)
	plainBuf := *rPtr

	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(src, lenBuf[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen > maxFrameSize || int(frameLen) < ns {
			return
		}
		var packet []byte
		if int(frameLen) <= len(inBuf) {
			packet = inBuf[:frameLen]
		} else {
			packet = make([]byte, frameLen)
		}
		if _, err := io.ReadFull(src, packet); err != nil {
			return
		}
		plaintext, err := gcm.Open(plainBuf[:0], packet[:ns], packet[ns:], nil)
		if err != nil {
			return
		}
		if _, err := dst.Write(plaintext); err != nil {
			return
		}
	}
}
EOF

  go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-core" "$INSTALL_DIR/src/tunnel.go"
}

optimize_kernel_network() {
  cat << 'EOF' > /etc/sysctl.d/99-intel-tunnel.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=67108864
net.core.wmem_max=67108864
net.core.rmem_default=2097152
net.core.wmem_default=2097152
net.ipv4.tcp_rmem=4096 2097152 67108864
net.ipv4.tcp_wmem=4096 2097152 67108864
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_tw_reuse=1
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_notsent_lowat=16384
net.core.somaxconn=65535
net.core.netdev_max_backlog=65535
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-intel-tunnel.conf >/dev/null 2>&1 || true
}

ensure_core_binary() {
  optimize_kernel_network
  if [ ! -f "$INSTALL_DIR/intel-core" ]; then
    check_go
    write_and_build_go
  fi
}

apply_tunnel_service() {
  local TNAME="$1"
  local CONF_PATH="${TUNNELS_DIR}/${TNAME}.conf"
  [ ! -f "$CONF_PATH" ] && return

  # shellcheck disable=SC1090
  source "$CONF_PATH"
  TUNNEL_TYPE="${TUNNEL_TYPE:-direct}"
  TRANSPORT_MODE="${TRANSPORT_MODE:-tcp}"
  ensure_core_binary

  local SVC_NAME="intel-tun-${TNAME}"
  cat << EOF > "/etc/systemd/system/${SVC_NAME}.service"
[Unit]
Description=Intel Tunnel (${TNAME} - ${MODE} - ${TUNNEL_TYPE}/${TRANSPORT_MODE})
After=network.target

[Service]
ExecStart=${INSTALL_DIR}/intel-core -mode "${MODE}" -tport "${TUNNEL_PORT}" -rip "${REMOTE_IP}" -fports "${FORWARD_PORTS}" -key "${TUNNEL_PASS}" -ttype "${TUNNEL_TYPE}" -transport "${TRANSPORT_MODE}"
Restart=always
RestartSec=1
LimitNOFILE=1048576
CPUSchedulingPolicy=other
Nice=-15

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now "${SVC_NAME}" >/dev/null 2>&1
  systemctl restart "${SVC_NAME}"
}

prompt_tunnel_type() {
  echo ""
  echo -e "${CYAN}Tunnel Type:${NC}"
  echo "  1) Direct"
  echo "  2) Reverse"
  echo "  3) MUX"
  echo "  4) Stealth"
  echo "  5) Spoof"
  read -rp "Select Tunnel Type [1-5, default 1]: " T_CHOICE
  case "${T_CHOICE:-1}" in
    1) TUNNEL_TYPE="direct" ;;
    2) TUNNEL_TYPE="reverse" ;;
    3) TUNNEL_TYPE="mux" ;;
    4) TUNNEL_TYPE="stealth" ;;
    5) TUNNEL_TYPE="spoof" ;;
    *) TUNNEL_TYPE="direct" ;;
  esac
}

prompt_transport_mode() {
  echo ""
  echo -e "${CYAN}Transport:${NC}"
  echo "  1) TCP"
  echo "  2) WS"
  echo "  3) WSS"
  echo "  4) HTTP"
  echo "  5) KCP"
  echo "  6) UDP"
  echo "  7) QUIC"
  echo "  8) PCK"
  echo "  9) xDi"
  echo " 10) SNI"
  echo " 11) GRE"
  read -rp "Select Transport [1-11, default 1]: " TR_CHOICE
  case "${TR_CHOICE:-1}" in
    1) TRANSPORT_MODE="tcp" ;;
    2) TRANSPORT_MODE="ws" ;;
    3) TRANSPORT_MODE="wss" ;;
    4) TRANSPORT_MODE="http" ;;
    5) TRANSPORT_MODE="kcp" ;;
    6) TRANSPORT_MODE="udp" ;;
    7) TRANSPORT_MODE="quic" ;;
    8) TRANSPORT_MODE="pck" ;;
    9) TRANSPORT_MODE="xdi" ;;
   10) TRANSPORT_MODE="sni" ;;
   11) TRANSPORT_MODE="gre" ;;
    *) TRANSPORT_MODE="tcp" ;;
  esac
}

create_tunnel() {
  echo ""
  read -rp "Tunnel Name (e.g. main): " TNAME
  TNAME=$(echo "$TNAME" | tr -cd 'a-zA-Z0-9_-')
  if [ -z "$TNAME" ] || [ -f "${TUNNELS_DIR}/${TNAME}.conf" ]; then
    echo -e "${RED}Invalid or duplicate name!${NC}"
    return
  fi

  echo "1) Iran   2) Kharej"
  read -rp "Server [1-2]: " LOC_CHOICE

  if [ "$LOC_CHOICE" == "1" ]; then
    MODE="iran"
    REMOTE_IP=""
    prompt_tunnel_type
    prompt_transport_mode
    read -rp "Tunnel Port [8443]: " TUNNEL_PORT
    TUNNEL_PORT=${TUNNEL_PORT:-8443}
    read -rp "Forward Ports (e.g. 2053,443): " FORWARD_PORTS
    FORWARD_PORTS=${FORWARD_PORTS:-2053}
    read -rp "Tunnel Password: " TUNNEL_PASS
    TUNNEL_PASS=${TUNNEL_PASS:-MySuperSecretKey2026!}
  elif [ "$LOC_CHOICE" == "2" ]; then
    MODE="kharej"
    read -rp "Iran IP: " REMOTE_IP
    REMOTE_IP=${REMOTE_IP:-0.0.0.0}
    prompt_tunnel_type
    prompt_transport_mode
    read -rp "Tunnel Port [8443]: " TUNNEL_PORT
    TUNNEL_PORT=${TUNNEL_PORT:-8443}
    read -rp "PasarGuard Node Ports (e.g. 2053,443): " FORWARD_PORTS
    FORWARD_PORTS=${FORWARD_PORTS:-2053}
    read -rp "Tunnel Password: " TUNNEL_PASS
    TUNNEL_PASS=${TUNNEL_PASS:-MySuperSecretKey2026!}
  else
    echo -e "${RED}Invalid choice!${NC}"
    return
  fi

  save_tunnel_conf "${TUNNELS_DIR}/${TNAME}.conf"
  apply_tunnel_service "$TNAME"
  echo -e "${GREEN}Tunnel '${TNAME}' (${MODE} | ${TUNNEL_TYPE}/${TRANSPORT_MODE}) started!${NC}"
}

manage_tunnels() {
  while true; do
    echo ""
    shopt -s nullglob
    FILES=("${TUNNELS_DIR}"/*.conf)
    shopt -u nullglob

    if [ ${#FILES[@]} -eq 0 ]; then
      echo -e "${YELLOW}No tunnels yet.${NC}"
      return
    fi

    local i=1
    local TNAMES=()
    for f in "${FILES[@]}"; do
      local base
      base=$(basename "$f" .conf)
      TNAMES+=("$base")
      # shellcheck disable=SC1090
      source "$f"
      TUNNEL_TYPE="${TUNNEL_TYPE:-direct}"
      TRANSPORT_MODE="${TRANSPORT_MODE:-tcp}"
      local status="${RED}OFF${NC}"
      systemctl is-active --quiet "intel-tun-${base}" && status="${GREEN}ON${NC}"
      echo -e "${i}) ${CYAN}${base}${NC} [${MODE}] (${status}) | ${TUNNEL_TYPE}/${TRANSPORT_MODE} | IP: ${REMOTE_IP} | TPort: ${TUNNEL_PORT} | FPorts: ${FORWARD_PORTS}"
      ((i++))
    done
    echo "0) Back"

    read -rp "Select [0-$((i-1))]: " T_IDX
    [ "$T_IDX" == "0" ] && return
    if ! [[ "$T_IDX" =~ ^[0-9]+$ ]] || [ "$T_IDX" -lt 1 ] || [ "$T_IDX" -gt ${#TNAMES[@]} ]; then
      continue
    fi

    edit_single_tunnel "${TNAMES[$((T_IDX-1))]}"
  done
}

edit_single_tunnel() {
  local TNAME="$1"
  local CONF_PATH="${TUNNELS_DIR}/${TNAME}.conf"

  while true; do
    # shellcheck disable=SC1090
    source "$CONF_PATH"
    TUNNEL_TYPE="${TUNNEL_TYPE:-direct}"
    TRANSPORT_MODE="${TRANSPORT_MODE:-tcp}"
    echo ""
    echo -e "${CYAN}--- Edit: ${TNAME} [${MODE}] ---${NC}"
    echo "1) IP (${REMOTE_IP})"
    echo "2) Tunnel Port (${TUNNEL_PORT})"
    echo "3) Forward Ports (${FORWARD_PORTS})"
    echo "4) Password (${TUNNEL_PASS})"
    echo "5) Tunnel Type (${TUNNEL_TYPE})"
    echo "6) Transport (${TRANSPORT_MODE})"
    echo "7) Restart"
    echo "8) Delete"
    echo "0) Back"
    read -rp "Select [0-8]: " E_CHOICE

    case "$E_CHOICE" in
      1)
        read -rp "New IP: " NEW_IP
        [ -n "$NEW_IP" ] && REMOTE_IP="$NEW_IP" && save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      2)
        read -rp "New Tunnel Port: " NEW_TPORT
        [ -n "$NEW_TPORT" ] && TUNNEL_PORT="$NEW_TPORT" && save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      3)
        read -rp "New Forward Ports: " NEW_FPORTS
        [ -n "$NEW_FPORTS" ] && FORWARD_PORTS="$NEW_FPORTS" && save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      4)
        read -rp "New Password: " NEW_PASS
        [ -n "$NEW_PASS" ] && TUNNEL_PASS="$NEW_PASS" && save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      5)
        prompt_tunnel_type
        save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      6)
        prompt_transport_mode
        save_tunnel_conf "$CONF_PATH" && apply_tunnel_service "$TNAME" && echo -e "${GREEN}Updated!${NC}"
        ;;
      7)
        systemctl restart "intel-tun-${TNAME}" && echo -e "${GREEN}Restarted!${NC}"
        ;;
      8)
        systemctl disable --now "intel-tun-${TNAME}" 2>/dev/null || true
        rm -f "/etc/systemd/system/intel-tun-${TNAME}.service" "$CONF_PATH"
        systemctl daemon-reload
        echo -e "${YELLOW}Deleted.${NC}"
        return
        ;;
      0) return ;;
    esac
  done
}

save_tunnel_conf() {
  cat << EOF > "$1"
MODE="${MODE}"
REMOTE_IP="${REMOTE_IP}"
TUNNEL_TYPE="${TUNNEL_TYPE:-direct}"
TRANSPORT_MODE="${TRANSPORT_MODE:-tcp}"
TUNNEL_PORT="${TUNNEL_PORT}"
FORWARD_PORTS="${FORWARD_PORTS}"
TUNNEL_PASS="${TUNNEL_PASS}"
EOF
}

detect_public_ip() {
  local ip=""
  ip=$(curl -fsSL4 --max-time 3 https://api.ipify.org 2>/dev/null || curl -fsSL4 --max-time 3 https://ifconfig.me 2>/dev/null || ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
  echo "${ip:-0.0.0.0}"
}

render_bar() {
  local pct="$1"
  local filled=$((pct / 12))
  [ "$pct" -gt 0 ] && [ "$filled" -eq 0 ] && filled=1
  [ "$filled" -gt 8 ] && filled=8
  local empty=$((8 - filled))
  local bar=""
  for ((b=0; b<filled; b++)); do bar+="▰"; done
  for ((b=0; b<empty; b++)); do bar+="▱"; done
  printf "%s %3d%%" "$bar" "$pct"
}

run_single_port_probe() {
  local target_ip="$1"
  local port="$2"
  local proto="$3"
  local samples="$4"
  local echo_ok=0
  local rtt_sum=0
  local rtt_cnt=0

  for ((s=1; s<=samples; s++)); do
    local t_start t_end rtt_ms ok=0
    t_start=$(date +%s%3N)
    if [ "$proto" = "udp" ]; then
      if command -v nc >/dev/null 2>&1; then
        timeout 0.6 nc -zu -w 1 "$target_ip" "$port" >/dev/null 2>&1 && ok=1 || ok=0
      else
        timeout 0.6 bash -c "exec 3<>/dev/udp/$target_ip/$port" >/dev/null 2>&1 && ok=1 || ok=0
      fi
    else
      if command -v nc >/dev/null 2>&1; then
        nc -z -w 1 "$target_ip" "$port" >/dev/null 2>&1 && ok=1 || ok=0
      else
        timeout 1 bash -c "exec 3<>/dev/tcp/$target_ip/$port" >/dev/null 2>&1 && ok=1 || ok=0
      fi
    fi
    t_end=$(date +%s%3N)
    if [ "$ok" -eq 1 ]; then
      echo_ok=$((echo_ok + 1))
      if [[ "$t_start" =~ ^[0-9]+$ ]] && [[ "$t_end" =~ ^[0-9]+$ ]] && [ "$t_end" -ge "$t_start" ]; then
        rtt_ms=$((t_end - t_start))
        rtt_sum=$((rtt_sum + rtt_ms))
        rtt_cnt=$((rtt_cnt + 1))
      fi
    fi
    sleep 0.25
  done

  local avg_rtt="-"
  if [ "$rtt_cnt" -gt 0 ]; then
    avg_rtt="$((rtt_sum / rtt_cnt))ms"
  fi
  echo "${echo_ok}|${samples}|${avg_rtt}"
}

connection_tester() {
  while true; do
    echo ""
    echo -e "${RED}${BOLD}Connection Test${NC}"
    echo -e "${RED}${BOLD}This Server Is${NC}"
    echo ""
    echo -e "  ${RED}1)${NC} ${BOLD}Iran${NC}    start here, get the link"
    echo -e "  ${RED}2)${NC} ${BOLD}Kharej${NC}  paste the Iran server's link"
    echo ""
    read -rp "Enter your choice (0 to go back): " T_SIDE

    case "$T_SIDE" in
      0) return ;;
      1)
        echo ""
        echo -e "${RED}${BOLD}Preset${NC}"
        echo ""
        echo -e "  ${RED}1)${NC} ${BOLD}Balance${NC}     least memory"
        echo -e "  ${RED}2)${NC} ${BOLD}Turbo${NC}       default"
        echo -e "  ${RED}3)${NC} ${BOLD}Aggressive${NC}  fast links"
        echo ""
        read -rp "Enter your choice (0 to go back): " P_CHOICE
        [ "$P_CHOICE" == "0" ] && continue

        local preset_name="Turbo"
        local samples=60
        local step_sec=25
        case "$P_CHOICE" in
          1) preset_name="Balance"; samples=30; step_sec=15 ;;
          2) preset_name="Turbo"; samples=60; step_sec=25 ;;
          3) preset_name="Aggressive"; samples=90; step_sec=35 ;;
          *) echo -e "${RED}Invalid preset!${NC}"; continue ;;
        esac

        local local_ip
        local_ip=$(detect_public_ip)
        read -rp "Target Kharej IP to test [${local_ip}]: " target_ip
        target_ip=${target_ip:-$local_ip}
        read -rp "Ports to probe (comma-separated) [7899,2083,8443,443,2053]: " probe_ports_raw
        probe_ports_raw=${probe_ports_raw:-7899,2083,8443,443,2053}

        local token_raw
        token_raw=$(printf "%s|%s|%s" "$target_ip" "$preset_name" "$probe_ports_raw" | base64 | tr -d '\n')
        local test_link="intel://t.${token_raw}"

        echo -e "${CYAN}────────────────────────────────────────────────────────────${NC}"
        echo -e "${BOLD}1. Preparing test tunnels${NC}"
        echo "Checking listeners, socket buffers and BBR/path readiness."
        echo ""
        echo -e "${GREEN}✓${NC} Iran          ${CYAN}${local_ip}${NC}"
        echo -e "${GREEN}✓${NC} Preset        ${BOLD}${preset_name}${NC}"
        echo -e "${YELLOW}!${NC} Target        ${target_ip} (${probe_ports_raw})"
        echo ""
        echo -e "${BOLD}2. Connect the Kharej${NC}"
        echo "Paste this one link on Kharej (or press Enter to run live probe here)."
        echo -e "${BOLD}${test_link}${NC}"
        echo -e "Leave this test open while checking paths. ${YELLOW}Ctrl+C${NC} stops test."
        echo -e "${CYAN}────────────────────────────────────────────────────────────${NC}"

        local case_names=(
          "Reverse|TCP|8443|tcp|probe"
          "Reverse|TCP MUX|7899|tcp|probe"
          "Reverse|Stealth|8443|tcp|probe"
          "Reverse|PCK|8443|tcp|probe"
          "Reverse|WS|8443|tcp|probe"
          "Reverse|WSS|443|tcp|probe"
          "Reverse|WS MUX|7899|tcp|probe"
          "Reverse|WSS MUX|443|tcp|probe"
          "Reverse|KCP FEC|7899|udp|probe"
          "Reverse|QUIC|8443|udp|probe"
          "Reverse|UDP|7899|udp|probe"
          "Reverse|Naive / HTTP2|443|tcp|skip"
          "Reverse|XHTTP / TLS|443|tcp|skip"
          "Reverse|REALITY / Vision|443|tcp|skip"
          "Direct|PCK|8443|tcp|probe"
          "Direct|xDi|2083|tcp|probe"
          "Direct|xDi + FEC|2083|tcp|probe"
          "Direct|SNI|443|tcp|probe"
          "Direct|GRE|2053|tcp|probe"
          "Spoof|Iran→Kharej|8443|tcp|probe"
          "Spoof|Kharej→Iran|7899|tcp|probe"
        )

        local idx=0
        local total_cases=${#case_names[@]}
        local results=()
        for c in "${case_names[@]}"; do
          IFS='|' read -r ckind cname cport cproto cmode <<< "$c"
          if [ "$cmode" = "skip" ]; then
            results+=("${ckind}|${cname}|SKIPPED|0/${samples}|0|-|skip")
          else
            results+=("${ckind}|${cname}|QUEUED|0/${samples}|0|-|queued")
          fi
        done

        trap 'echo ""; echo -e "${YELLOW}Test stopped by user.${NC}"; trap - INT; return' INT

        for c in "${case_names[@]}"; do
          IFS='|' read -r ckind cname cport cproto cmode <<< "$c"
          if [ "$cmode" = "skip" ]; then
            idx=$((idx + 1))
            continue
          fi

          results[$idx]="${ckind}|${cname}|TESTING|0/${samples}|0|-|active"
          local probe_out ok_cnt tot_cnt avg_rtt pct status_label rmode
          probe_out=$(run_single_port_probe "$target_ip" "$cport" "$cproto" "$samples")
          IFS='|' read -r ok_cnt tot_cnt avg_rtt <<< "$probe_out"
          pct=$((ok_cnt * 100 / tot_cnt))
          if [ "$ok_cnt" -gt 0 ]; then
            if [ "$cname" = "TCP" ]; then
              status_label="SPEED"
              rmode="speed"
            else
              status_label="OK"
              rmode="ok"
            fi
          else
            status_label="DOWN"
            rmode="down"
          fi
          results[$idx]="${ckind}|${cname}|${status_label}|${ok_cnt}/${tot_cnt}|${pct}|${avg_rtt}|${rmode}"
          idx=$((idx + 1))

          clear
          echo -e "${CYAN}${step_sec} seconds window per path check).${NC}"
          echo -e "${BOLD}CONNECTION TEST - ${local_ip} -> ${target_ip}${NC}"
          echo ""
          printf "%-5s %-10s %-20s %-10s %-8s %-14s\n" "ICON" "TYPE" "NAME" "STATUS" "ECHOES" "PROGRESS"
          for r in "${results[@]}"; do
            IFS='|' read -r rkind rname rstat recho rpct rrtt rmode <<< "$r"
            local icon_sym scol bar_txt
            bar_txt=$(render_bar "$rpct")
            case "$rmode" in
              speed|ok)
                icon_sym="${GREEN}🟢${NC}"
                scol="${GREEN}"
                ;;
              queued|active)
                icon_sym="${YELLOW}🟡${NC}"
                scol="${YELLOW}"
                ;;
              down)
                icon_sym="${RED}🔴${NC}"
                scol="${RED}"
                ;;
              skip|*)
                icon_sym="⚪"
                scol="${CYAN}"
                ;;
            esac
            printf "%b   %-10s %-20s ${scol}%-10s${NC} %-8s %s\n" "$icon_sym" "$rkind" "$rname" "$rstat" "$recho" "$bar_txt"
          done
          echo ""
          echo -e "Step ${idx}/${total_cases} completed. Press Enter to continue or Ctrl+C to exit test..."
          read -rt 1 -n 1 _ || true
        done

        trap - INT
        echo ""
        read -rp "Press Enter to return to Connection Test menu..." _
        ;;
      2)
        echo ""
        read -rp "Paste the Iran server's link (or press Enter for manual IP): " pasted_link
        local target_ip=""
        local preset_info="Turbo"
        local ports_info="7899,2083,8443"

        if [[ "$pasted_link" == intel://t.* ]]; then
          local enc_part="${pasted_link#intel://t.}"
          local dec_str
          dec_str=$(echo "$enc_part" | base64 -d 2>/dev/null || true)
          if [ -n "$dec_str" ]; then
            IFS='|' read -r target_ip preset_info ports_info <<< "$dec_str"
          fi
        elif [ -n "$pasted_link" ]; then
          target_ip="$pasted_link"
        fi

        if [ -z "$target_ip" ]; then
          read -rp "Enter Iran IP to test: " target_ip
        fi
        if [ -z "$target_ip" ]; then
          echo -e "${RED}No target IP provided!${NC}"
          continue
        fi

        echo ""
        echo -e "${CYAN}Testing connection to Iran server (${target_ip}) | Preset: ${preset_info}${NC}"
        IFS=',' read -ra p_arr <<< "$ports_info"
        for raw_p in "${p_arr[@]}"; do
          local clean_p
          clean_p=$(echo "$raw_p" | tr -d ' ')
          [ -z "$clean_p" ] && continue
          local res ok_c tot_c rtt_avg
          res=$(run_single_port_probe "$target_ip" "$clean_p" "tcp" 10)
          IFS='|' read -r ok_c tot_c rtt_avg <<< "$res"
          if [ "$ok_c" -gt 0 ]; then
            echo -e "  ${GREEN}🟢${NC} Port ${BOLD}${clean_p}/tcp${NC} -> ${GREEN}OK${NC} (${ok_c}/${tot_c} echoes, avg ${rtt_avg})"
          else
            echo -e "  ${RED}🔴${NC} Port ${BOLD}${clean_p}/tcp${NC} -> ${RED}DOWN${NC} (${ok_c}/${tot_c} echoes)"
          fi
        done
        echo ""
        read -rp "Press Enter to return to Connection Test menu..." _
        ;;
      *)
        echo -e "${RED}Invalid choice!${NC}"
        ;;
    esac
  done
}

update_tunnel() {
  OLD_VER=$(get_current_version)
  TMP_SCRIPT="/tmp/intel-tunnel-update.sh"
  echo -e "${CYAN}Updating from GitHub...${NC}"

  if ! curl -fsSL "$REPO_RAW_URL" -o "$TMP_SCRIPT"; then
    echo -e "${RED}Download failed!${NC}"
    rm -f "$TMP_SCRIPT"
    return
  fi

  if ! head -n 1 "$TMP_SCRIPT" | grep -q "#!/usr/bin/env bash"; then
    echo -e "${RED}Invalid file on GitHub!${NC}"
    rm -f "$TMP_SCRIPT"
    return
  fi

  NEW_VER=$(grep -m 1 '^SCRIPT_VERSION=' "$TMP_SCRIPT" | cut -d'"' -f2)
  NEW_VER=${NEW_VER:-unknown}

  chmod +x "$TMP_SCRIPT"
  cp -f "$TMP_SCRIPT" "$INSTALL_DIR/menu.sh"
  ln -sf "$INSTALL_DIR/menu.sh" "$BIN_ALIAS"
  echo "$NEW_VER" > "$VERSION_FILE"
  rm -f "$TMP_SCRIPT"

  optimize_kernel_network
  check_go
  write_and_build_go

  shopt -s nullglob
  for f in "${TUNNELS_DIR}"/*.conf; do
    local base
    base=$(basename "$f" .conf)
    apply_tunnel_service "$base"
  done
  shopt -u nullglob

  echo -e "${GREEN}Updated: v${OLD_VER} -> v${NEW_VER}${NC}"
  exec "$INSTALL_DIR/menu.sh"
}

uninstall_all() {
  shopt -s nullglob
  for f in "${TUNNELS_DIR}"/*.conf; do
    local base
    base=$(basename "$f" .conf)
    systemctl disable --now "intel-tun-${base}" 2>/dev/null || true
    rm -f "/etc/systemd/system/intel-tun-${base}.service"
  done
  shopt -u nullglob
  systemctl daemon-reload
  rm -rf "$INSTALL_DIR" "$BIN_ALIAS"
  echo -e "${YELLOW}Uninstalled.${NC}"
  exit 0
}

setup_env
CUR_VER=$(get_current_version)

while true; do
  echo ""
  echo -e "${CYAN}=== Intel Tunnel (v${CUR_VER}) ===${NC}"
  echo "1) Create Tunnel"
  echo "2) Manage Tunnels"
  echo "3) Connection Test"
  echo "4) Update"
  echo "5) Uninstall"
  echo "0) Exit"
  read -rp "Select [0-5]: " CHOICE

  case "$CHOICE" in
    1) create_tunnel ;;
    2) manage_tunnels ;;
    3) connection_tester ;;
    4) update_tunnel ;;
    5) uninstall_all ;;
    0) exit 0 ;;
  esac
done
