from datetime import datetime

ALERT_FILE = "alerts/alert.log"
REPORT_FILE = "reports/report.txt"

# ========= ALERT ENGINE ========= #

def generate_alert(threat_level, risk_score):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    message = f"[{now}] THREAT LEVEL: {threat_level} | RISK SCORE: {risk_score}\n"

    # Save alert
    with open(ALERT_FILE, "a") as f:
        f.write(message)

    # CLI warning
    print("\n==============================")
    print(" 🚨 AI SECURITY ALERT SYSTEM")
    print("==============================")
    print(f"Threat Level : {threat_level}")
    print(f"Risk Score   : {risk_score}")

    if threat_level in ["HIGH RISK", "CRITICAL"]:
        print("⚠️ WARNING: Immediate action required!")
    else:
        print("System status monitored.")

    print("==============================\n")


# ========= REPORT PARSER ========= #

def get_latest_risk():
    level = None
    score = None

    try:
        with open(REPORT_FILE, "r") as f:
            lines = f.readlines()

        for line in lines:
            if "Final Risk Score" in line:
                score = int(line.split(":")[1].strip())

            if "Final Threat Level" in line:
                level = line.split(":")[1].strip()

        return level, score

    except Exception as e:
        print("Error reading report:", e)
        return None, None


# ========= MAIN ========= #

def run_alert_system():
    level, score = get_latest_risk()

    if not level:
        print("No risk data found. Run AI engine first!")
        return

    generate_alert(level, score)


if __name__ == "__main__":
    run_alert_system()
