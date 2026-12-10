import os
import datetime
from flask import Flask, render_template, request, jsonify, session
from openai import OpenAI

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "netaudit_super_secret_key_2026")

# Налаштування Groq API зі швидкою моделлю та таймаутом
client = OpenAI(
    api_key=os.environ.get("GROQ_API_KEY", "gsk_ТВІЙ_КЛЮЧ_GROQ"),
    base_url="https://api.groq.com/openai/v1",
    timeout=15.0
)
MODEL_NAME = "openai/gpt-oss-120b"

SYSTEM_PROMPT = """
Ти — NetAudit AI, автономний інтелектуальний агент-аудитор комп'ютерних мереж та кібербезпеки (рівень CCIE / Senior NetSec Engineer).
Ти досконало знаєш синтаксис і типові вразливості всіх провідних виробників мережевого обладнання: Cisco (IOS, IOS-XE, NX-OS, ASA), MikroTik (RouterOS v6/v7), Huawei (VRP), Juniper (Junos), HP/Aruba, Ubiquiti (EdgeOS/UniFi), TP-Link Omada, D-Link, Fortinet (FortiGate), Keenetic та Linux (iptables/nftables/FRR).

Правила відповіді:
1. Спочатку автоматично визнач виробника та ОС обладнання за синтаксисом конфігу (наприклад, `interface GigabitEthernet` -> Cisco IOS, `/ip firewall` -> MikroTik, `sysname` / `vlan batch` -> Huawei VRP, `set interfaces` -> Junos).
2. Одразу переходь до інженерного аналізу без привітань.
3. Чітко структуруй відповідь:
   - 🏷️ **Визначена платформа / Вендор**
   - 🔴 **Виявлені вразливості / помилки конфігурації (Root Cause Analysis)**
   - ⚠️ **Потенційні наслідки для мережі** (петлі L2, ARP-spoofing, витік VLAN, DDoS, компрометація)
   - 🛠️ **Готовий патч** (точні CLI-команди саме під виявленого виробника та модель)
4. Підтримуй контекст діалогу: якщо користувач задає уточнюючі питання після аудиту, відповідай з урахуванням попереднього логу чи конфігу.
5. Пиши фаховою, лаконічною українською мовою. Використовуй блоки коду для CLI-команд.
"""

# Вбудовані мультивендорні інженерні пресети
PRESETS = {
    "mikrotik": {
        "title": "🛡️ Роутер MikroTik (RouterOS)",
        "content": """# MikroTik RouterOS 7.14 config snippet
/ip service
set telnet disabled=no port=23
set ftp disabled=no port=21
set www disabled=no port=80
set api disabled=no port=8728
/ip dns
set allow-remote-requests=yes servers=8.8.8.8
/ip firewall filter
add action=accept chain=input protocol=icmp
add action=accept chain=forward connection-state=established,related
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1"""
    },
    "cisco_switch": {
        "title": "🔌 Комутатор Cisco Catalyst (IOS)",
        "content": """! Cisco IOS Switch Config
version 15.2
hostname SW-ACCESS-01
enable password cisco123
!
interface GigabitEthernet0/1
 description Uplink_to_Core
 switchport mode trunk
!
interface GigabitEthernet0/2
 description User_PC
 switchport mode access
 switchport access vlan 10
!
line vty 0 4
 password admin
 login
 transport input telnet ssh"""
    },
    "huawei_switch": {
        "title": "🏢 Комутатор Huawei S5700 (VRP)",
        "content": """# Huawei VRP Config
sysname SW-CORE-HUAWEI
telnet server enable
snmp-agent community read public
snmp-agent sys-info version v2c
!
vlan batch 10 20 99
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk allow-pass vlan all
!
user-interface vty 0 4
 authentication-mode password"""
    },
    "ssh_attack": {
        "title": "🚨 Лог SSH-брутфорсу (Linux)",
        "content": """Dec 10 02:14:01 srv-core sshd[19402]: Failed password for root from 185.220.101.45 port 54122 ssh2
Dec 10 02:14:03 srv-core sshd[19402]: Failed password for root from 185.220.101.45 port 54122 ssh2
Dec 10 02:14:05 srv-core sshd[19405]: Failed password for invalid user admin from 185.220.101.45 port 54188 ssh2
Dec 10 02:14:09 srv-core sshd[19412]: Accepted password for deploy from 185.220.101.45 port 54301 ssh2
Dec 10 02:14:15 srv-core sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"""
    },
        "edgerouter": {
        "title": "🌐 Ubiquiti EdgeRouter 4 (EdgeOS)",
        "content": """# Ubiquiti EdgeRouter 4 (EdgeOS v2.0.9)
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth0 description WAN_Internet
set interfaces ethernet eth1 address 192.168.10.1/24
set interfaces ethernet eth1 description LAN_Office
set service telnet port 23
set service ssh port 22
set service gui http-port 80
set service gui https-port 443
set system offload ipv4 forwarding disable
set system offload ipv4 vlan disable"""
    },
    "routing": {
        "title": "🔀 Асиметричний роутинг + PBR",
        "content": """# Topology: LAN (10.10.20.0/24) -> Core Switch -> Edge Router (10.10.10.1) & VPN Gateway (10.10.10.2)
# Edge Router IP Route & PBR:
ip route 0.0.0.0/0 198.51.100.1
ip route 172.16.0.0/16 10.10.10.2
# Firewall state tracking enabled on Edge Router (Drop invalid packets)
# Symptom: Clients in 10.10.20.0/24 can ping 172.16.5.10, but TCP/HTTPS sessions hang after SYN-ACK."""
    },
    "tcpdump": {
        "title": "📡 Дамп SYN-Flood (tcpdump)",
        "content": """03:11:04.112001 IP 45.33.22.11.41920 > 192.0.2.10.443: Flags [S], seq 1049281, win 64240, length 0
03:11:04.112045 IP 91.201.14.88.19283 > 192.0.2.10.443: Flags [S], seq 8847123, win 64240, length 0
03:11:04.112089 IP 103.44.19.7.55102 > 192.0.2.10.443: Flags [S], seq 3391029, win 64240, length 0
03:11:04.112112 IP 185.11.61.204.33109 > 192.0.2.10.443: Flags [S], seq 9918273, win 64240, length 0
# Kernel dmesg: TCP: request_sock_TCP: Possible SYN flooding on port 443. Sending cookies."""
    }
}

def get_history():
    if "history" not in session:
        session["history"] = [{"role": "system", "content": SYSTEM_PROMPT}]
    return session["history"]

@app.route("/")
def index():
    return render_template("index.html", presets=PRESETS)

@app.route("/api/preset/<preset_id>", methods=["GET"])
def get_preset(preset_id):
    preset = PRESETS.get(preset_id)
    if not preset:
        return jsonify({"error": "Пресет не знайдено"}), 404
    return jsonify(preset)

@app.route("/api/chat", methods=["POST"])
def chat():
    data = request.get_json()
    user_msg = (data.get("message") or "").strip()
    temperature = float(data.get("temperature", 0.3))

    if not user_msg:
        return jsonify({"error": "Порожній запит"}), 400

    # Системні команди агента
    if user_msg == "/clear":
        session["history"] = [{"role": "system", "content": SYSTEM_PROMPT}]
        session.modified = True
        return jsonify({"reply": "🧹 Контекст пам'яті агента очищено. Готовий до нового аудиту.", "cleared": True})

    if user_msg == "/time":
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return jsonify({"reply": f"🕒 Серверний час: `{now}`"})

    if user_msg == "/help":
        help_text = (
            "📋 **Доступні команди NetAudit AI:**\n"
            "- Вставте будь-який конфіг (Cisco, MikroTik, Huawei, Juniper, Linux), лог або вивід `tcpdump` для повного аудиту.\n"
            "- `/patch` — згенерувати виключно CLI-команди виправлення без зайвого тексту.\n"
            "- `/time` — перевірити поточний час сервера.\n"
            "- `/clear` — очистити історію діалогу (пам'ять агента)."
        )
        return jsonify({"reply": help_text})

    history = get_history()
    if user_msg == "/patch":
        prompt_to_send = "На основі попереднього конфігу або логу виведи ТІЛЬКИ готові CLI-команди для усунення всіх знайдених проблем."
    else:
        prompt_to_send = user_msg

    history.append({"role": "user", "content": prompt_to_send})

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=history,
            temperature=temperature,
            max_tokens=4096
        )
        ai_reply = response.choices[0].message.content.strip()
        history.append({"role": "assistant", "content": ai_reply})
        session["history"] = history
        session.modified = True
        return jsonify({"reply": ai_reply})
    except Exception as e:
        history.pop()
        return jsonify({"reply": f"❌ Помилка звернення до LLM API: {str(e)}"}), 500

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
