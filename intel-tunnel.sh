#!/usr/bin/env bash
set -e

SCRIPT_VERSION="2.6.0"
INSTALL_DIR="/opt/intel-tunnel"
TUNNELS_DIR="${INSTALL_DIR}/tunnels"
BIN_ALIAS="/usr/local/bin/oo"
VERSION_FILE="${INSTALL_DIR}/version.txt"
REPO_RAW_URL="https://raw.githubusercontent.com/knokjadgal-glitch/intel-tunnel/main/intel-tunnel.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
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
	flag.Parse()

	key := deriveKey(*secret)
	ports := strings.Split(*forwardPorts, ",")

	if *mode == "kharej" {
		runKharej(*tunnelPort, *remoteIP, key)
	} else {
		runIran(*tunnelPort, *remoteIP, ports, key)
	}
}

func runKharej(tport, allowedIranIP string, key []byte) {
	ln, err := net.Listen("tcp", "0.0.0.0:"+tport)
	if err != nil {
		log.Fatalf("Listen error: %v", err)
	}
	log.Printf("[KHAREJ] Low-Latency Engine listening on 0.0.0.0:%s", tport)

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
		go handleKharejConn(conn, key)
	}
}

func handleKharejConn(tunnelConn net.Conn, key []byte) {
	defer tunnelConn.Close()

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

func runIran(tport, kharejIP string, fports []string, key []byte) {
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
				go handleIranUser(userConn, remoteAddr, localPort, key)
			}
		}(portStr)
	}
	wg.Wait()
}

func handleIranUser(userConn net.Conn, remoteAddr, localPort string, key []byte) {
	defer userConn.Close()

	var portNum uint16
	fmt.Sscanf(localPort, "%d", &portNum)
	portHeader := make([]byte, 2)
	binary.BigEndian.PutUint16(portHeader, portNum)

	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 10 * time.Second}
	var tunnelConn net.Conn
	var err error
	if remoteAddr != "" {
		tunnelConn, err = dialer.Dial("tcp", remoteAddr)
		if err != nil {
			return
		}
	} else {
		tunnelConn, err = dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", portNum))
		if err != nil {
			return
		}
		defer tunnelConn.Close()
		tuneTCP(tunnelConn)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer tunnelConn.Close()
			_, _ = io.Copy(tunnelConn, userConn)
		}()
		go func() {
			defer wg.Done()
			defer userConn.Close()
			_, _ = io.Copy(userConn, tunnelConn)
		}()
		wg.Wait()
		return
	}
	defer tunnelConn.Close()
	tuneTCP(tunnelConn)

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
  ensure_core_binary

  local SVC_NAME="intel-tun-${TNAME}"
  cat << EOF > "/etc/systemd/system/${SVC_NAME}.service"
[Unit]
Description=Intel Tunnel (${TNAME} - ${MODE})
After=network.target

[Service]
ExecStart=${INSTALL_DIR}/intel-core -mode "${MODE}" -tport "${TUNNEL_PORT}" -rip "${REMOTE_IP}" -fports "${FORWARD_PORTS}" -key "${TUNNEL_PASS}"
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
  echo -e "${GREEN}Tunnel '${TNAME}' (${MODE}) started!${NC}"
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
      local status="${RED}OFF${NC}"
      systemctl is-active --quiet "intel-tun-${base}" && status="${GREEN}ON${NC}"
      echo -e "${i}) ${CYAN}${base}${NC} [${MODE}] (${status}) | IP: ${REMOTE_IP} | TPort: ${TUNNEL_PORT} | FPorts: ${FORWARD_PORTS}"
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
    echo ""
    echo -e "${CYAN}--- Edit: ${TNAME} [${MODE}] ---${NC}"
    echo "1) IP (${REMOTE_IP})"
    echo "2) Tunnel Port (${TUNNEL_PORT})"
    echo "3) Forward Ports (${FORWARD_PORTS})"
    echo "4) Password (${TUNNEL_PASS})"
    echo "5) Restart"
    echo "6) Delete"
    echo "0) Back"
    read -rp "Select [0-6]: " E_CHOICE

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
        systemctl restart "intel-tun-${TNAME}" && echo -e "${GREEN}Restarted!${NC}"
        ;;
      6)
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
TUNNEL_PORT="${TUNNEL_PORT}"
FORWARD_PORTS="${FORWARD_PORTS}"
TUNNEL_PASS="${TUNNEL_PASS}"
EOF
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
  echo "3) Update"
  echo "4) Uninstall"
  echo "0) Exit"
  read -rp "Select [0-4]: " CHOICE

  case "$CHOICE" in
    1) create_tunnel ;;
    2) manage_tunnels ;;
    3) update_tunnel ;;
    4) uninstall_all ;;
    0) exit 0 ;;
  esac
done
