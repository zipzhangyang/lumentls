#!/usr/bin/env bash
set -euo pipefail

REPO="zipzhangyang/lumentls"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/main"
BIN_PATH="/usr/local/bin/lumentls"
CONF_DIR="/etc/lumentls"
CONF_FILE="${CONF_DIR}/server.json"
EXE_PATH="${CONF_DIR}/LumenTLS.exe"
SERVICE_FILE="/etc/systemd/system/lumentls.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "${RED}请使用 root 用户运行此脚本（例如 sudo -i 后执行）。${NC}"
        exit 1
    fi
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *)
            echo -e "${RED}不支持的 CPU 架构: $(uname -m)${NC}" >&2
            exit 1
            ;;
    esac
}

install_deps() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y >/dev/null 2>&1 || true
        apt-get install -y curl jq ca-certificates >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl jq ca-certificates >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl jq ca-certificates >/dev/null 2>&1 || true
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache curl jq ca-certificates >/dev/null 2>&1 || true
    fi
}

get_public_ip() {
    local ip=""
    ip="$(curl -fsSL4 --max-time 4 https://api.ipify.org 2>/dev/null || true)"
    if [ -z "$ip" ]; then
        ip="$(curl -fsSL4 --max-time 4 https://ifconfig.me 2>/dev/null || true)"
    fi
    if [ -z "$ip" ]; then
        ip="<你的服务器IP>"
    fi
    echo "$ip"
}

open_firewall() {
    local port="$1"
    local dlport="${2:-0}"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${port}/tcp" >/dev/null 2>&1 || true
        if [ "$dlport" -gt 0 ] 2>/dev/null; then
            ufw allow "${dlport}/tcp" >/dev/null 2>&1 || true
        fi
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1 || true
        if [ "$dlport" -gt 0 ] 2>/dev/null; then
            firewall-cmd --permanent --add-port="${dlport}/tcp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
}

download_binaries() {
    local arch
    arch="$(detect_arch)"
    echo -e "${CYAN}正在下载 LumenTLS 服务端 (${arch})...${NC}"
    curl -fsSL "${RAW_BASE}/dist/lumentls-linux-${arch}" -o "${BIN_PATH}.tmp"
    chmod +x "${BIN_PATH}.tmp"
    mv "${BIN_PATH}.tmp" "${BIN_PATH}"

    mkdir -p "${CONF_DIR}"
    echo -e "${CYAN}正在拉取 Windows 客户端 LumenTLS.exe 到服务器...${NC}"
    if ! curl -fsSL "${RAW_BASE}/LumenTLS.exe" -o "${EXE_PATH}.tmp"; then
        echo -e "${YELLOW}提示：拉取 LumenTLS.exe 失败，可稍后从 GitHub 仓库直接下载。${NC}"
        rm -f "${EXE_PATH}.tmp"
    else
        mv "${EXE_PATH}.tmp" "${EXE_PATH}"
    fi
}

write_systemd() {
    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=LumenTLS v2 Anti-Censorship Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -c ${CONF_FILE}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable lumentls >/dev/null 2>&1 || true
}

choose_sni() {
    echo -e "\n请选择伪装目标网站（需支持 TLS 1.3 + H2，且无强制跳转）：" >&2
    echo "  1) learn.microsoft.com （微软文档，推荐）" >&2
    echo "  2) dl.google.com       （谷歌下载，加密握手）" >&2
    echo "  3) www.apple.com       （苹果官网）" >&2
    echo "  4) 自定义域名" >&2
    read -rp "请输入选项 [1-4，默认 1]: " sni_choice
    case "${sni_choice:-1}" in
        1) echo "learn.microsoft.com" ;;
        2) echo "dl.google.com" ;;
        3) echo "www.apple.com" ;;
        4)
            read -rp "请输入自定义 SNI 域名: " custom_sni
            echo "${custom_sni:-learn.microsoft.com}"
            ;;
        *) echo "learn.microsoft.com" ;;
    esac
}

show_node_info() {
    if [ ! -f "${CONF_FILE}" ]; then
        echo -e "${RED}尚未安装或找不到配置文件 ${CONF_FILE}${NC}"
        return
    fi
    local ip port pub sni sid dlport
    ip="$(get_public_ip)"
    port="$(grep -oE '"listen_addr"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/' | sed 's/^://')"
    pub="$(grep -oE '"public_key"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
    sni="$(grep -oE '"server_name"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
    sid="$(grep -oE '"short_id"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
    dlport="$(grep -oE '"download_port"[[:space:]]*:[[:space:]]*[0-9]+' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *([0-9]+)/\1/')"
    dlport="${dlport:-0}"

    local uri="lumentls://${pub}@${ip}:${port}?sni=${sni}&sid=${sid}&fp=chrome#LumenTLS-${ip}"

    echo -e "\n${GREEN}================ LumenTLS v2 节点信息 ================${NC}"
    echo -e "  服务器 IP   : ${CYAN}${ip}${NC}"
    echo -e "  监听端口    : ${CYAN}${port} (TCP)${NC}"
    echo -e "  伪装 SNI    : ${CYAN}${sni}${NC}"
    echo -e "  X25519 公钥 : ${CYAN}${pub}${NC}"
    echo -e "  ShortID     : ${CYAN}${sid}${NC}"
    echo -e "  uTLS 指纹   : ${CYAN}chrome${NC}"
    echo -e "\n${YELLOW}一键导入链接（复制粘贴到 LumenTLS.exe）：${NC}"
    echo -e "${GREEN}${uri}${NC}"
    if [ "${dlport}" -gt 0 ] 2>/dev/null; then
        echo -e "\n${YELLOW}客户端直链下载（在本地浏览器打开）：${NC}"
        echo -e "  引导页 : ${CYAN}http://${ip}:${dlport}/${NC}"
        echo -e "  直链   : ${CYAN}http://${ip}:${dlport}/LumenTLS.exe${NC}"
        echo -e "  ${RED}安全提示：下载完客户端后，建议进入菜单 [2] 将下载端口设为 0 关闭！${NC}"
    fi
    echo -e "${GREEN}======================================================${NC}\n"
}

port_in_use_info() {
    local port="$1"
    local line=""
    if command -v ss >/dev/null 2>&1; then
        line="$(ss -tlnp 2>/dev/null | awk -v p=":${port}$" '$4 ~ p' | grep -v 'users:(("lumentls"' | head -n1 || true)"
    elif command -v netstat >/dev/null 2>&1; then
        line="$(netstat -tlnp 2>/dev/null | awk -v p=":${port}$" '$4 ~ p' | grep -v '/lumentls' | head -n1 || true)"
    fi
    echo "$line"
}

prompt_port() {
    local prompt_text="$1"
    local default_port="$2"
    local allow_zero="${3:-0}"
    local port info proc force_use
    while true; do
        read -rp "${prompt_text}" port
        port="${port:-${default_port}}"
        if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 0 ] || [ "$port" -gt 65535 ] || { [ "$allow_zero" != "1" ] && [ "$port" -eq 0 ]; }; then
            echo -e "${RED}请输入有效的端口号（1-65535）${NC}" >&2
            continue
        fi
        if [ "$port" -eq 0 ]; then
            echo "0"
            return
        fi
        info="$(port_in_use_info "$port")"
        if [ -n "$info" ]; then
            proc="$(echo "$info" | grep -oE 'users:\(\("[^"]+",pid=[0-9]+' | head -n1 | sed -E 's/users:\(\("([^"]+)",pid=([0-9]+)/\1 (PID \2)/' || true)"
            if [ -n "$proc" ]; then
                echo -e "${YELLOW}提示：端口 ${port} 当前已被 ${proc} 占用！${NC}" >&2
            else
                echo -e "${YELLOW}提示：端口 ${port} 当前已被其他程序占用！${NC}" >&2
            fi
            echo -e "${YELLOW}建议更换一个空闲端口（例如 9443、10443、20443），或先停止占用该端口的服务。${NC}" >&2
            read -rp "是否仍强制使用端口 ${port}? [y/N，默认重新输入]: " force_use
            if [[ "${force_use:-n}" =~ ^[Yy]$ ]]; then
                echo "$port"
                return
            fi
            continue
        fi
        echo "$port"
        return
    done
}

install_or_update() {
    install_deps
    download_binaries

    local port sni dlport
    port="$(prompt_port "请输入服务监听端口 [默认 443]: " "443" "0")"
    sni="$(choose_sni)"
    dlport="$(prompt_port "请输入客户端 LumenTLS.exe 下载端口 [默认 8080，填 0 关闭]: " "8080" "1")"

    local keys priv pub sid
    keys="$("${BIN_PATH}" -keygen)"
    priv="$(echo "$keys" | grep '^PRIVATE_KEY=' | cut -d= -f2)"
    pub="$(echo "$keys" | grep '^PUBLIC_KEY=' | cut -d= -f2)"
    sid="$(echo "$keys" | grep '^SHORT_ID=' | cut -d= -f2)"

    mkdir -p "${CONF_DIR}"
    cat > "${CONF_FILE}" <<EOF
{
  "mode": "server",
  "listen_addr": ":${port}",
  "server_name": "${sni}",
  "dest_addr": "${sni}:443",
  "private_key": "${priv}",
  "public_key": "${pub}",
  "short_id": "${sid}",
  "download_port": ${dlport},
  "download_dir": "${CONF_DIR}"
}
EOF

    open_firewall "${port}" "${dlport}"
    write_systemd
    systemctl restart lumentls || true
    sleep 1
    if systemctl is-active --quiet lumentls; then
        echo -e "${GREEN}LumenTLS v2 安装并启动成功！${NC}"
        show_node_info
    else
        echo -e "${RED}LumenTLS v2 启动失败，请检查端口占用或下方日志：${NC}"
        systemctl status lumentls --no-pager || true
        journalctl -u lumentls -n 20 --no-pager || true
    fi
}

modify_config() {
    if [ ! -f "${CONF_FILE}" ]; then
        echo -e "${RED}请先执行菜单 [1] 安装 LumenTLS。${NC}"
        return
    fi
    local port sni regen dlport
    port="$(prompt_port "请输入新的监听端口 [默认 443]: " "443" "0")"
    sni="$(choose_sni)"
    read -rp "是否重新生成 X25519 密钥与 ShortID? [y/N]: " regen
    dlport="$(prompt_port "请输入客户端下载端口 [填 0 关闭，默认 0]: " "0" "1")"

    local priv pub sid
    if [[ "${regen:-n}" =~ ^[Yy]$ ]]; then
        local keys
        keys="$("${BIN_PATH}" -keygen)"
        priv="$(echo "$keys" | grep '^PRIVATE_KEY=' | cut -d= -f2)"
        pub="$(echo "$keys" | grep '^PUBLIC_KEY=' | cut -d= -f2)"
        sid="$(echo "$keys" | grep '^SHORT_ID=' | cut -d= -f2)"
    else
        priv="$(grep -oE '"private_key"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
        pub="$(grep -oE '"public_key"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
        sid="$(grep -oE '"short_id"[[:space:]]*:[[:space:]]*"[^"]*"' "${CONF_FILE}" | head -n1 | sed -E 's/.*: *"([^"]*)"/\1/')"
    fi

    cat > "${CONF_FILE}" <<EOF
{
  "mode": "server",
  "listen_addr": ":${port}",
  "server_name": "${sni}",
  "dest_addr": "${sni}:443",
  "private_key": "${priv}",
  "public_key": "${pub}",
  "short_id": "${sid}",
  "download_port": ${dlport},
  "download_dir": "${CONF_DIR}"
}
EOF
    open_firewall "${port}" "${dlport}"
    systemctl restart lumentls || true
    sleep 1
    if systemctl is-active --quiet lumentls; then
        echo -e "${GREEN}配置已更新并重启服务！${NC}"
        show_node_info
    else
        echo -e "${RED}服务重启失败，请检查端口占用或下方日志：${NC}"
        systemctl status lumentls --no-pager || true
        journalctl -u lumentls -n 20 --no-pager || true
    fi
}

uninstall_all() {
    read -rp "确认彻底卸载 LumenTLS 吗? [y/N]: " confirm
    if [[ ! "${confirm:-n}" =~ ^[Yy]$ ]]; then
        return
    fi
    systemctl stop lumentls >/dev/null 2>&1 || true
    systemctl disable lumentls >/dev/null 2>&1 || true
    rm -f "${SERVICE_FILE}" "${BIN_PATH}"
    rm -rf "${CONF_DIR}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo -e "${GREEN}LumenTLS 已彻底卸载。${NC}"
}

main_menu() {
    require_root
    while true; do
        echo -e "${CYAN}===========================================${NC}"
        echo -e "${CYAN}       LumenTLS v2 服务端一键管理脚本      ${NC}"
        echo -e "${CYAN}===========================================${NC}"
        echo "  1. 安装 / 更新 LumenTLS 服务端"
        echo "  2. 修改配置（端口 / SNI / 密钥 / 下载端口）"
        echo "  3. 查看节点信息、导入链接与下载链接"
        echo "  4. 启动 / 重启服务"
        echo "  5. 停止服务"
        echo "  6. 查看运行状态与实时日志"
        echo "  7. 彻底卸载 LumenTLS"
        echo "  0. 退出脚本"
        echo -e "${CYAN}-------------------------------------------${NC}"
        read -rp "请输入数字选择 [0-7]: " choice
        case "${choice}" in
            1) install_or_update ;;
            2) modify_config ;;
            3) show_node_info ;;
            4) systemctl restart lumentls && echo -e "${GREEN}服务已重启${NC}" || echo -e "${RED}服务重启失败，请按 [6] 查看日志${NC}" ;;
            5) systemctl stop lumentls || true; echo -e "${YELLOW}服务已停止${NC}" ;;
            6) systemctl status lumentls --no-pager || true; echo -e "\n${CYAN}--- 最近日志 ---${NC}"; journalctl -u lumentls -n 30 --no-pager || true ;;
            7) uninstall_all ;;
            0) exit 0 ;;
            *) echo -e "${RED}无效选项，请输入 0-7${NC}" ;;
        esac
    done
}

main_menu
