


نماد SH
intel-tunnel
#!/usr/bin/env bash
set -e

SCRIPT_VERSION="2.0.0"
INSTALL_DIR="/opt/intel-tunnel"
TUNNELS_DIR="${INSTALL_DIR}/tunnels"
BIN_ALIAS="/usr/local/bin/oo"
VERSION_FILE="${INSTALL_DIR}/version.txt"

DEFAULT_REPO_RAW_URL="https://raw.githubusercontent.com/knokjadgal-glitch/intel-tunnel/main/intel-tunnel.sh"
CONFIG_FILE="${INSTALL_DIR}/tunnel.conf"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}Please run this script as root (sudo bash intel-tunnel.sh)${NC}"
  exit 1
fi

setup_env() {
  mkdir -p "$INSTALL_DIR" "$TUNNELS_DIR"
  echo "$SCRIPT_VERSION" > "$VERSION_FILE"
  if [ -f "$0" ] && [ "$0" != "$INSTALL_DIR/menu.sh" ]; then
    cp -f "$0" "$INSTALL_DIR/menu.sh"
  fi
  if [ -f "$INSTALL_DIR/menu.sh" ]; then
    chmod +x "$INSTALL_DIR/menu.sh"
    ln -sf "$INSTALL_DIR/menu.sh" "$BIN_ALIAS"
  fi
  if [ ! -f "$CONFIG_FILE" ]; then
    cat << EOF > "$CONFIG_FILE"
REPO_RAW_URL="${DEFAULT_REPO_RAW_URL}"
EOF
  fi
}

load_config() {
  if [ -f "$CONFIG_FILE" ]; then
    # shellcheck disable=SC1090
    source "$CONFIG_FILE"
  fi
  REPO_RAW_URL="${REPO_RAW_URL:-$DEFAULT_REPO_RAW_URL}"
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
    echo -e "${YELLOW}Go is not installed. Installing Go...${NC}"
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
	"strings"
	"sync"
	"time"
)

func deriveKey(secret string) []byte {
	hash := sha256.Sum256([]byte(secret))
	return hash[:]
}

func tuneTCP(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(15 * time.Second)
		tcp.SetReadBuffer(4 * 1024 * 1024)
		tcp.SetWriteBuffer(4 * 1024 * 1024)
	}
}

func main() {
	mode := flag.String("mode", "iran", "Mode: iran (bridge) or kharej (destination)")
	tunnelPort := flag.String("tport", "8443", "Tunnel port")
	remoteIP := flag.String("rip", "", "Remote server IP (Kharej IP on Iran, or Allowed Iran IP on Kharej)")
	forwardPorts := flag.String("fports", "2053", "Comma-separated forward ports (e.g. 2053,2083,443)")
	secret := flag.String("key", "MySuperSecretKey2026!", "Tunnel encryption password")
	flag.Parse()

	key := deriveKey(*secret)
	ports := strings.Split(*forwardPorts, ",")

	if *mode == "kharej" {
		runKharej(*tunnelPort, *remoteIP, key)
	} else {
		runIran(*tunnelPort, *remoteIP, ports, key)
	}
}

// Kharej (Destination): receives encrypted tunnel traffic + target port header, forwards to local PasarGuard node
func runKharej(tport, allowedIranIP string, key []byte) {
	ln, err := net.Listen("tcp", "0.0.0.0:"+tport)
	if err != nil {
		log.Fatalf("Kharej listen error on %s: %v", tport, err)
	}
	log.Printf("[KHAREJ] Tunnel listening on 0.0.0.0:%s (Allowed Iran IP: %s)", tport, allowedIranIP)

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

	// Read first encrypted frame containing target local port (2 bytes)
	firstPayload, err := readEncryptedFrame(tunnelConn, key)
	if err != nil || len(firstPayload) < 2 {
		return
	}
	targetPort := binary.BigEndian.Uint16(firstPayload[:2])
	targetAddr := fmt.Sprintf("127.0.0.1:%d", targetPort)

	localConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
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
		encryptStream(tunnelConn, localConn, key, nil)
	}()
	wg.Wait()
}

// Iran (Bridge): listens on user ports and forwards traffic to Kharej server
func runIran(tport, kharejIP string, fports []string, key []byte) {
	if kharejIP == "" {
		log.Fatalf("Remote Kharej IP is required in Iran mode")
	}
	remoteAddr := net.JoinHostPort(kharejIP, tport)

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
				log.Printf("[IRAN] Failed to listen on port %s: %v", localPort, err)
				return
			}
			log.Printf("[IRAN] Forwarding user port %s -> %s", localPort, remoteAddr)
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

	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}
	tunnelConn, err := dialer.Dial("tcp", remoteAddr)
	if err != nil {
		return
	}
	defer tunnelConn.Close()
	tuneTCP(tunnelConn)

	// Send initial handshake with destination port
	if err := writeEncryptedFrame(tunnelConn, portHeader, key); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer tunnelConn.Close()
		encryptStream(tunnelConn, userConn, key, nil)
	}()
	go func() {
		defer wg.Done()
		defer userConn.Close()
		decryptStream(userConn, tunnelConn, key)
	}()
	wg.Wait()
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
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
	if frameLen > 10*1024*1024 {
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

func encryptStream(dst io.Writer, src io.Reader, key []byte, prefix []byte) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	bufPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(bufPtr)
	buf := *bufPtr
	nonce := make([]byte, gcm.NonceSize())
	lenBuf := make([]byte, 4)

	for {
		n, err := src.Read(buf)
		if n > 0 {
			io.ReadFull(rand.Reader, nonce)
			ciphertext := gcm.Seal(nonce, nonce, buf[:n], nil)
			binary.BigEndian.PutUint32(lenBuf, uint32(len(ciphertext)))
			if _, wErr := dst.Write(lenBuf); wErr != nil {
				return
			}
			if _, wErr := dst.Write(ciphertext); wErr != nil {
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
	lenBuf := make([]byte, 4)
	ns := gcm.NonceSize()

	for {
		if _, err := io.ReadFull(src, lenBuf); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint32(lenBuf)
		if frameLen > 10*1024*1024 {
			return
		}
		packet := make([]byte, frameLen)
		if _, err := io.ReadFull(src, packet); err != nil {
			return
		}
		if len(packet) < ns {
			return
		}
		plaintext, err := gcm.Open(nil, packet[:ns], packet[ns:], nil)
		if err != nil {
			return
		}
		if _, err := dst.Write(plaintext); err != nil {
			return
		}
	}
}
EOF

  echo -e "${CYAN}Compiling high-speed Intel Tunnel binary...${NC}"
  go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-core" "$INSTALL_DIR/src/tunnel.go"
}

ensure_core_binary() {
  if [ ! -f "$INSTALL_DIR/intel-core" ]; then
    check_go
    write_and_build_go
  fi
}

apply_tunnel_service() {
  local TNAME="$1"
  local CONF_PATH="${TUNNELS_DIR}/${TNAME}.conf"
  if [ ! -f "$CONF_PATH" ]; then
    echo -e "${RED}Config not found for ${TNAME}${NC}"
    return
  fi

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
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now "${SVC_NAME}"
  systemctl restart "${SVC_NAME}"
}

create_tunnel() {
  echo ""
  echo -e "${CYAN}--- Create New Intel Tunnel ---${NC}"
  read -rp "Enter Tunnel Name (English, e.g. main or germany1): " TNAME
  TNAME=$(echo "$TNAME" | tr -cd 'a-zA-Z0-9_-')
  if [ -z "$TNAME" ]; then
    echo -e "${RED}Invalid tunnel name!${NC}"
    return
  fi
  if [ -f "${TUNNELS_DIR}/${TNAME}.conf" ]; then
    echo -e "${YELLOW}A tunnel named '${TNAME}' already exists! Manage it from option 2.${NC}"
    return
  fi

  echo "Select Server Location:"
  echo "1) Iran Server (Users connect here -> forwards to Kharej)"
  echo "2) Kharej Server (Destination -> sends to local PasarGuard node)"
  read -rp "Select [1-2]: " LOC_CHOICE

  if [ "$LOC_CHOICE" == "1" ]; then
    MODE="iran"
    read -rp "Enter Kharej Server IP: " REMOTE_IP
    read -rp "Enter Tunnel Port (default 8443): " TUNNEL_PORT
    TUNNEL_PORT=${TUNNEL_PORT:-8443}
    read -rp "Enter Forward Ports for Users (comma-separated, e.g. 2053,2083,443): " FORWARD_PORTS
    FORWARD_PORTS=${FORWARD_PORTS:-2053}
    read -rp "Enter Tunnel Password (must match Kharej): " TUNNEL_PASS
    TUNNEL_PASS=${TUNNEL_PASS:-MySuperSecretKey2026!}
  elif [ "$LOC_CHOICE" == "2" ]; then
    MODE="kharej"
    read -rp "Enter Iran Server IP (for whitelist security, or 0.0.0.0 for any): " REMOTE_IP
    REMOTE_IP=${REMOTE_IP:-0.0.0.0}
    read -rp "Enter Tunnel Port (must match Iran, default 8443): " TUNNEL_PORT
    TUNNEL_PORT=${TUNNEL_PORT:-8443}
    read -rp "Enter PasarGuard Node Ports (comma-separated, e.g. 2053,2083,443): " FORWARD_PORTS
    FORWARD_PORTS=${FORWARD_PORTS:-2053}
    read -rp "Enter Tunnel Password (must match Iran): " TUNNEL_PASS
    TUNNEL_PASS=${TUNNEL_PASS:-MySuperSecretKey2026!}
  else
    echo -e "${RED}Invalid choice!${NC}"
    return
  fi

  cat << EOF > "${TUNNELS_DIR}/${TNAME}.conf"
MODE="${MODE}"
REMOTE_IP="${REMOTE_IP}"
TUNNEL_PORT="${TUNNEL_PORT}"
FORWARD_PORTS="${FORWARD_PORTS}"
TUNNEL_PASS="${TUNNEL_PASS}"
EOF

  apply_tunnel_service "$TNAME"
  echo -e "${GREEN}Tunnel '${TNAME}' (${MODE}) created and started successfully!${NC}"
}

manage_tunnels() {
  while true; do
    echo ""
    echo -e "${CYAN}--- Manage Tunnels ---${NC}"
    shopt -s nullglob
    FILES=("${TUNNELS_DIR}"/*.conf)
    shopt -u nullglob

    if [ ${#FILES[@]} -eq 0 ]; then
      echo -e "${YELLOW}No tunnels found. Create one from Option 1 first.${NC}"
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
      local status
      if systemctl is-active --quiet "intel-tun-${base}"; then
        status="${GREEN}ACTIVE${NC}"
      else
        status="${RED}STOPPED${NC}"
      fi
      echo -e "${i}) ${CYAN}${base}${NC} [${MODE}] | Status: ${status} | Remote IP: ${REMOTE_IP} | Tunnel Port: ${TUNNEL_PORT} | Forward Ports: ${FORWARD_PORTS}"
      ((i++))
    done
    echo "0) Back to Main Menu"

    read -rp "Select a tunnel number to edit/manage [0-$((i-1))]: " T_IDX
    if [ "$T_IDX" == "0" ]; then
      return
    fi
    if ! [[ "$T_IDX" =~ ^[0-9]+$ ]] || [ "$T_IDX" -lt 1 ] || [ "$T_IDX" -gt ${#TNAMES[@]} ]; then
      echo -e "${RED}Invalid selection!${NC}"
      continue
    fi

    local SELECTED="${TNAMES[$((T_IDX-1))]}"
    edit_single_tunnel "$SELECTED"
  done
}

edit_single_tunnel() {
  local TNAME="$1"
  local CONF_PATH="${TUNNELS_DIR}/${TNAME}.conf"

  while true; do
    # shellcheck disable=SC1090
    source "$CONF_PATH"
    echo ""
    echo -e "${CYAN}========================================${NC}"
    echo -e "${CYAN}   Editing Tunnel: ${TNAME} (${MODE})   ${NC}"
    echo -e "${CYAN}========================================${NC}"
    if [ "$MODE" == "iran" ]; then
      echo "1) Edit Kharej Server IP      [Current: ${REMOTE_IP}]"
    else
      echo "1) Edit Allowed Iran IP       [Current: ${REMOTE_IP}]"
    fi
    echo "2) Edit Tunnel Port           [Current: ${TUNNEL_PORT}]"
    echo "3) Edit Forward Ports         [Current: ${FORWARD_PORTS}]"
    echo "4) Edit Tunnel Password       [Current: ${TUNNEL_PASS}]"
    echo "5) Edit Server Mode (Iran/Kharej) [Current: ${MODE}]"
    echo "6) Restart This Tunnel"
    echo "7) Check Service Status / Logs"
    echo "8) Delete This Tunnel"
    echo "0) Back to Tunnel List"
    echo -e "${CYAN}========================================${NC}"
    read -rp "Select an option [0-8]: " E_CHOICE

    case "$E_CHOICE" in
      1)
        read -rp "Enter new IP address: " NEW_IP
        if [ -n "$NEW_IP" ]; then
          REMOTE_IP="$NEW_IP"
          save_tunnel_conf "$CONF_PATH"
          apply_tunnel_service "$TNAME"
          echo -e "${GREEN}IP updated and tunnel restarted!${NC}"
        fi
        ;;
      2)
        read -rp "Enter new Tunnel Port: " NEW_TPORT
        if [ -n "$NEW_TPORT" ]; then
          TUNNEL_PORT="$NEW_TPORT"
          save_tunnel_conf "$CONF_PATH"
          apply_tunnel_service "$TNAME"
          echo -e "${GREEN}Tunnel port updated and tunnel restarted!${NC}"
        fi
        ;;
      3)
        read -rp "Enter new Forward Ports (comma-separated, e.g. 2053,2083,443): " NEW_FPORTS
        if [ -n "$NEW_FPORTS" ]; then
          FORWARD_PORTS="$NEW_FPORTS"
          save_tunnel_conf "$CONF_PATH"
          apply_tunnel_service "$TNAME"
          echo -e "${GREEN}Forward ports updated and tunnel restarted!${NC}"
        fi
        ;;
      4)
        read -rp "Enter new Tunnel Password: " NEW_PASS
        if [ -n "$NEW_PASS" ]; then
          TUNNEL_PASS="$NEW_PASS"
          save_tunnel_conf "$CONF_PATH"
          apply_tunnel_service "$TNAME"
          echo -e "${GREEN}Password updated and tunnel restarted!${NC}"
        fi
        ;;
      5)
        echo "1) Iran (Bridge)   2) Kharej (Destination)"
        read -rp "Select mode [1-2]: " M_CHOICE
        if [ "$M_CHOICE" == "1" ]; then MODE="iran"; fi
        if [ "$M_CHOICE" == "2" ]; then MODE="kharej"; fi
        save_tunnel_conf "$CONF_PATH"
        apply_tunnel_service "$TNAME"
        echo -e "${GREEN}Mode updated to ${MODE} and restarted!${NC}"
        ;;
      6)
        systemctl restart "intel-tun-${TNAME}" && echo -e "${GREEN}Tunnel '${TNAME}' restarted.${NC}"
        ;;
      7)
        systemctl status "intel-tun-${TNAME}" --no-pager || true
        ;;
      8)
        read -rp "Are you sure you want to delete tunnel '${TNAME}'? (y/n): " CONFIRM
        if [ "$CONFIRM" == "y" ] || [ "$CONFIRM" == "Y" ]; then
          systemctl disable --now "intel-tun-${TNAME}" 2>/dev/null || true
          rm -f "/etc/systemd/system/intel-tun-${TNAME}.service" "$CONF_PATH"
          systemctl daemon-reload
          echo -e "${YELLOW}Tunnel '${TNAME}' deleted.${NC}"
          return
        fi
        ;;
      0)
        return
        ;;
      *)
        echo -e "${RED}Invalid option!${NC}"
        ;;
    esac
  done
}

save_tunnel_conf() {
  local CONF_PATH="$1"
  cat << EOF > "$CONF_PATH"
MODE="${MODE}"
REMOTE_IP="${REMOTE_IP}"
TUNNEL_PORT="${TUNNEL_PORT}"
FORWARD_PORTS="${FORWARD_PORTS}"
TUNNEL_PASS="${TUNNEL_PASS}"
EOF
}

enable_bbr_and_optimize() {
  cat << 'EOF' > /etc/sysctl.d/99-intel-tunnel.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_tw_reuse=1
net.core.somaxconn=65535
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-intel-tunnel.conf
  echo -e "${GREEN}BBR & High-Speed Kernel Network Buffers enabled!${NC}"
}

update_tunnel() {
  load_config
  OLD_VER=$(get_current_version)
  echo -e "${CYAN}Current Installed Version:${NC} v${OLD_VER}"
  echo -e "${CYAN}Current GitHub Raw URL:${NC} ${REPO_RAW_URL}"
  read -rp "Press Enter to update from this URL (or type new URL): " INPUT_URL
  if [ -n "$INPUT_URL" ]; then
    REPO_RAW_URL="$INPUT_URL"
    cat << EOF > "$CONFIG_FILE"
REPO_RAW_URL="${REPO_RAW_URL}"
EOF
  fi

  TMP_SCRIPT="/tmp/intel-tunnel-update.sh"
  echo -e "${CYAN}Downloading latest version from GitHub...${NC}"
  if ! curl -fsSL "$REPO_RAW_URL" -o "$TMP_SCRIPT"; then
    echo -e "${RED}Failed to download from GitHub.${NC}"
    rm -f "$TMP_SCRIPT"
    return
  fi

  if ! head -n 1 "$TMP_SCRIPT" | grep -q "#!/usr/bin/env bash"; then
    echo -e "${RED}Invalid script file downloaded. Aborting.${NC}"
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

  check_go
  write_and_build_go

  shopt -s nullglob
  for f in "${TUNNELS_DIR}"/*.conf; do
    local base
    base=$(basename "$f" .conf)
    systemctl restart "intel-tun-${base}" 2>/dev/null || true
  done
  shopt -u nullglob

  echo -e "${GREEN}Updated successfully! Version: v${OLD_VER} -> v${NEW_VER}${NC}"
  exec "$INSTALL_DIR/menu.sh"
}

uninstall_all() {
  read -rp "Uninstall all Intel Tunnels and remove 'oo'? (y/n): " CONFIRM
  if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then
    return
  fi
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
  echo -e "${YELLOW}All Intel Tunnels and 'oo' shortcut removed.${NC}"
  exit 0
}

setup_env
load_config
CUR_VER=$(get_current_version)

while true; do
  echo ""
  echo -e "${CYAN}========================================${NC}"
  echo -e "${CYAN}   Intel Dedicated Tunnel (v${CUR_VER})    ${NC}"
  echo -e "${CYAN}   (Type 'oo' anytime to open menu)     ${NC}"
  echo -e "${CYAN}========================================${NC}"
  echo "1) Create New Tunnel (Iran / Kharej)"
  echo "2) Manage & Edit Tunnels"
  echo "3) Enable BBR & High-Speed Network Boost"
  echo "4) Update Tunnel from GitHub"
  echo "5) Uninstall Everything"
  echo "0) Exit"
  echo -e "${CYAN}========================================${NC}"
  read -rp "Select an option [0-5]: " CHOICE

  case "$CHOICE" in
    1) create_tunnel ;;
    2) manage_tunnels ;;
    3) enable_bbr_and_optimize ;;
    4) update_tunnel ;;
    5) uninstall_all ;;
    0) exit 0 ;;
    *) echo -e "${RED}Invalid option!${NC}" ;;
  esac
done
درحال تحلیل
