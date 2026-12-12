


نماد SH
intel-tunnel
#!/usr/bin/env bash
set -e

SCRIPT_VERSION="1.2.0"
INSTALL_DIR="/opt/intel-tunnel"
BIN_ALIAS="/usr/local/bin/oo"
SERVICE_NAME="intel-tunnel"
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

setup_alias() {
  mkdir -p "$INSTALL_DIR"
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

write_sources() {
  mkdir -p "$INSTALL_DIR/src"

  cat << 'EOF' > "$INSTALL_DIR/src/server.go"
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"time"
)

func deriveKey(secret string) []byte {
	hash := sha256.Sum256([]byte(secret))
	return hash[:]
}

func main() {
	listenAddr := flag.String("listen", "0.0.0.0:8443", "Tunnel listen address")
	targetAddr := flag.String("target", "127.0.0.1:2053", "Target VPN service address")
	secret := flag.String("key", "MySuperSecretKey2026!", "Encryption key")
	flag.Parse()

	key := deriveKey(*secret)
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("Listen error: %v", err)
	}
	log.Printf("Intel Tunnel Server listening on %s -> target %s", *listenAddr, *targetAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			tcpConn.SetNoDelay(true)
			tcpConn.SetKeepAlive(true)
			tcpConn.SetKeepAlivePeriod(15 * time.Second)
		}
		go handleClient(conn, *targetAddr, key)
	}
}

func handleClient(tunnelConn net.Conn, targetAddr string, key []byte) {
	defer tunnelConn.Close()
	targetConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer targetConn.Close()

	if tcpConn, ok := targetConn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	errCh := make(chan error, 2)
	go func() { errCh <- decryptCopy(targetConn, tunnelConn, key) }()
	go func() { errCh <- encryptCopy(tunnelConn, targetConn, key) }()
	<-errCh
}

func encryptCopy(dst io.Writer, src io.Reader, key []byte) error {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	buf := make([]byte, 32*1024)
	nonce := make([]byte, gcm.NonceSize())

	for {
		n, err := src.Read(buf)
		if n > 0 {
			io.ReadFull(rand.Reader, nonce)
			ciphertext := gcm.Seal(nonce, nonce, buf[:n], nil)
			lenBuf := make([]byte, 2)
			binary.BigEndian.PutUint16(lenBuf, uint16(len(ciphertext)))
			if _, wErr := dst.Write(append(lenBuf, ciphertext...)); wErr != nil {
				return wErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func decryptCopy(dst io.Writer, src io.Reader, key []byte) error {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	lenBuf := make([]byte, 2)

	for {
		if _, err := io.ReadFull(src, lenBuf); err != nil {
			return err
		}
		packetLen := binary.BigEndian.Uint16(lenBuf)
		packet := make([]byte, packetLen)
		if _, err := io.ReadFull(src, packet); err != nil {
			return err
		}
		nonceSize := gcm.NonceSize()
		if len(packet) < nonceSize {
			return io.ErrUnexpectedEOF
		}
		plaintext, err := gcm.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
		if err != nil {
			return err
		}
		if _, err := dst.Write(plaintext); err != nil {
			return err
		}
	}
}
EOF

  cat << 'EOF' > "$INSTALL_DIR/src/client.go"
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"time"
)

func deriveKey(secret string) []byte {
	hash := sha256.Sum256([]byte(secret))
	return hash[:]
}

func main() {
	localAddr := flag.String("listen", "0.0.0.0:2053", "Local listen address for users")
	remoteAddr := flag.String("remote", "127.0.0.1:8443", "Remote tunnel server address")
	secret := flag.String("key", "MySuperSecretKey2026!", "Encryption key")
	flag.Parse()

	key := deriveKey(*secret)
	ln, err := net.Listen("tcp", *localAddr)
	if err != nil {
		log.Fatalf("Listen error: %v", err)
	}
	log.Printf("Intel Tunnel Client listening on %s -> remote %s", *localAddr, *remoteAddr)

	for {
		userConn, err := ln.Accept()
		if err != nil {
			continue
		}
		if tcpConn, ok := userConn.(*net.TCPConn); ok {
			tcpConn.SetNoDelay(true)
		}
		go forwardUser(userConn, *remoteAddr, key)
	}
}

func forwardUser(userConn net.Conn, remoteAddr string, key []byte) {
	defer userConn.Close()
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}
	tunnelConn, err := dialer.Dial("tcp", remoteAddr)
	if err != nil {
		return
	}
	defer tunnelConn.Close()

	if tcpConn, ok := tunnelConn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	errCh := make(chan error, 2)
	go func() { errCh <- encryptCopy(tunnelConn, userConn, key) }()
	go func() { errCh <- decryptCopy(userConn, tunnelConn, key) }()
	<-errCh
}

func encryptCopy(dst io.Writer, src io.Reader, key []byte) error {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	buf := make([]byte, 32*1024)
	nonce := make([]byte, gcm.NonceSize())

	for {
		n, err := src.Read(buf)
		if n > 0 {
			io.ReadFull(rand.Reader, nonce)
			ciphertext := gcm.Seal(nonce, nonce, buf[:n], nil)
			lenBuf := make([]byte, 2)
			binary.BigEndian.PutUint16(lenBuf, uint16(len(ciphertext)))
			if _, wErr := dst.Write(append(lenBuf, ciphertext...)); wErr != nil {
				return wErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func decryptCopy(dst io.Writer, src io.Reader, key []byte) error {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	lenBuf := make([]byte, 2)

	for {
		if _, err := io.ReadFull(src, lenBuf); err != nil {
			return err
		}
		packetLen := binary.BigEndian.Uint16(lenBuf)
		packet := make([]byte, packetLen)
		if _, err := io.ReadFull(src, packet); err != nil {
			return err
		}
		nonceSize := gcm.NonceSize()
		if len(packet) < nonceSize {
			return io.ErrUnexpectedEOF
		}
		plaintext, err := gcm.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
		if err != nil {
			return err
		}
		if _, err := dst.Write(plaintext); err != nil {
			return err
		}
	}
}
EOF
}

install_server() {
  check_go
  write_sources
  echo -e "${CYAN}Building Intel Tunnel Server...${NC}"
  go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-server" "$INSTALL_DIR/src/server.go"

  read -rp "Enter Tunnel Listen Port (default 8443): " LPORT
  LPORT=${LPORT:-8443}
  read -rp "Enter Target VPN Local Port (default 2053): " TPORT
  TPORT=${TPORT:-2053}
  read -rp "Enter Secret Encryption Key (default MySuperSecretKey2026!): " SKEY
  SKEY=${SKEY:-MySuperSecretKey2026!}

  cat << EOF > /etc/systemd/system/${SERVICE_NAME}.service
[Unit]
Description=Intel Tunnel Server
After=network.target

[Service]
ExecStart=${INSTALL_DIR}/intel-server -listen "0.0.0.0:${LPORT}" -target "127.0.0.1:${TPORT}" -key "${SKEY}"
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now ${SERVICE_NAME}
  echo -e "${GREEN}Server installed and started on port ${LPORT} -> 127.0.0.1:${TPORT}${NC}"
}

install_client() {
  check_go
  write_sources
  echo -e "${CYAN}Building Intel Tunnel Client...${NC}"
  go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-client" "$INSTALL_DIR/src/client.go"

  read -rp "Enter Local Port for Users (default 2053): " LPORT
  LPORT=${LPORT:-2053}
  read -rp "Enter Remote Kharej Server IP: " RIP
  read -rp "Enter Remote Tunnel Port (default 8443): " RPORT
  RPORT=${RPORT:-8443}
  read -rp "Enter Secret Encryption Key (must match server): " SKEY
  SKEY=${SKEY:-MySuperSecretKey2026!}

  cat << EOF > /etc/systemd/system/${SERVICE_NAME}.service
[Unit]
Description=Intel Tunnel Client
After=network.target

[Service]
ExecStart=${INSTALL_DIR}/intel-client -listen "0.0.0.0:${LPORT}" -remote "${RIP}:${RPORT}" -key "${SKEY}"
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now ${SERVICE_NAME}
  echo -e "${GREEN}Client installed and started on port ${LPORT} -> ${RIP}:${RPORT}${NC}"
}

enable_bbr() {
  cat << 'EOF' >> /etc/sysctl.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
  sysctl -p
  echo -e "${GREEN}BBR congestion control enabled!${NC}"
}

service_status() {
  systemctl status ${SERVICE_NAME} --no-pager || echo -e "${RED}Service not installed.${NC}"
}

restart_service() {
  systemctl restart ${SERVICE_NAME} && echo -e "${GREEN}Service restarted.${NC}"
}

update_tunnel() {
  load_config
  OLD_VER=$(get_current_version)
  echo -e "${CYAN}Current Installed Version:${NC} v${OLD_VER}"
  echo -e "${CYAN}Current GitHub Raw URL:${NC} ${REPO_RAW_URL}"
  read -rp "Enter/Confirm GitHub Raw URL for intel-tunnel.sh (or press Enter to keep current): " INPUT_URL
  if [ -n "$INPUT_URL" ]; then
    REPO_RAW_URL="$INPUT_URL"
    cat << EOF > "$CONFIG_FILE"
REPO_RAW_URL="${REPO_RAW_URL}"
EOF
  fi

  TMP_SCRIPT="/tmp/intel-tunnel-update.sh"
  echo -e "${CYAN}Downloading latest version from GitHub...${NC}"
  if ! curl -fsSL "$REPO_RAW_URL" -o "$TMP_SCRIPT"; then
    echo -e "${RED}Failed to download script from GitHub. Check URL or network access.${NC}"
    rm -f "$TMP_SCRIPT"
    return
  fi

  if ! head -n 1 "$TMP_SCRIPT" | grep -q "#!/usr/bin/env bash"; then
    echo -e "${RED}Downloaded file does not look like a valid bash script. Aborting.${NC}"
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

  write_sources
  if [ -f "$INSTALL_DIR/intel-server" ] && command -v go >/dev/null 2>&1; then
    go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-server" "$INSTALL_DIR/src/server.go"
  fi
  if [ -f "$INSTALL_DIR/intel-client" ] && command -v go >/dev/null 2>&1; then
    go build -ldflags="-s -w" -o "$INSTALL_DIR/intel-client" "$INSTALL_DIR/src/client.go"
  fi

  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}.service"; then
    systemctl restart ${SERVICE_NAME} || true
  fi

  echo -e "${GREEN}Updated successfully! Version: v${OLD_VER} -> v${NEW_VER}${NC}"
  exec "$INSTALL_DIR/menu.sh"
}

uninstall_all() {
  systemctl disable --now ${SERVICE_NAME} 2>/dev/null || true
  rm -f /etc/systemd/system/${SERVICE_NAME}.service
  systemctl daemon-reload
  rm -rf "$INSTALL_DIR" "$BIN_ALIAS"
  echo -e "${YELLOW}Intel Tunnel and 'oo' shortcut completely removed.${NC}"
  exit 0
}

setup_alias
load_config
CUR_VER=$(get_current_version)

while true; do
  echo ""
  echo -e "${CYAN}========================================${NC}"
  echo -e "${CYAN}   Intel Dedicated Tunnel (v${CUR_VER})    ${NC}"
  echo -e "${CYAN}   (Type 'oo' anytime to open menu)     ${NC}"
  echo -e "${CYAN}========================================${NC}"
  echo "1) Install & Configure Server (Kharej / Destination)"
  echo "2) Install & Configure Client (Iran / Bridge)"
  echo "3) Enable BBR (Boost Tunnel Speed)"
  echo "4) Check Tunnel Status"
  echo "5) Restart Tunnel Service"
  echo "6) Update Tunnel from GitHub"
  echo "7) Uninstall Everything"
  echo "0) Exit"
  echo -e "${CYAN}========================================${NC}"
  read -rp "Select an option [0-7]: " CHOICE

  case "$CHOICE" in
    1) install_server ;;
    2) install_client ;;
    3) enable_bbr ;;
    4) service_status ;;
    5) restart_service ;;
    6) update_tunnel ;;
    7) uninstall_all ;;
    0) exit 0 ;;
    *) echo -e "${RED}Invalid option!${NC}" ;;
  esac
done
درحال تحلیل
