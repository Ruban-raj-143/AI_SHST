from datetime import datetime

# ========= AI KNOWLEDGE BASE ========= #

SUSPICIOUS_KEYWORDS = [
    "nc", "netcat", "nmap", "hydra", "msfconsole",
    "meterpreter", "john", "hashcat", "aircrack",
    "wireshark", "tcpdump", "ettercap"
]

RISKY_SERVICES = [
    "telnet", "ftp", "rsh", "rexec", "vsftpd", "tftp"
]

# ========= DATA READERS ========= #

def read_file(path):
    try:
        with open(path, "r") as f:
            return f.readlines()
    except:
        return []


# ========= AI PROCESS ANALYZER ========= #

def ai_process_analyzer(lines):
    results = []
    risk_score = 0

    for line in lines:
        for key in SUSPICIOUS_KEYWORDS:
            if key in line.lower():
                results.append(("PROCESS", key, "SUSPICIOUS", 60))
                risk_score += 60

    return results, risk_score


# ========= AI SERVICE ANALYZER ========= #

def ai_service_analyzer(lines):
    results = []
    risk_score = 0

    for line in lines:
        for svc in RISKY_SERVICES:
            if svc in line.lower():
                results.append(("SERVICE", svc, "RISKY", 50))
                risk_score += 50

    return results, risk_score


# ========= FINAL ANALYZER ========= #

def run_analyzer():
    process_lines = read_file("data/process.log")
    service_lines = read_file("data/services.log")

    proc_results, proc_risk = ai_process_analyzer(process_lines)
    svc_results, svc_risk = ai_service_analyzer(service_lines)

    total_risk = proc_risk + svc_risk

    # Final system classification
    if total_risk <= 50:
        system_level = "SAFE"
    elif total_risk <= 100:
        system_level = "LOW RISK"
    elif total_risk <= 200:
        system_level = "MEDIUM RISK"
    elif total_risk <= 300:
        system_level = "HIGH RISK"
    else:
        system_level = "CRITICAL"

    # ===== OUTPUT ===== #
    print("\n==============================")
    print(" AI SYSTEM ANALYZER (AI-SHST)")
    print("==============================")

    if not proc_results and not svc_results:
        print("No suspicious activity detected ✅")
    else:
        print("\nDetected Threats:\n")
        print("TYPE\tNAME\t\tLEVEL\t\tSCORE")
        print("----------------------------------------------")

        for r in proc_results + svc_results:
            print(f"{r[0]}\t{r[1]}\t\t{r[2]}\t\t{r[3]}")

    print("\n----------------------------------------------")
    print(f"Final System Risk Score : {total_risk}")
    print(f"Final Threat Level      : {system_level}")
    print("----------------------------------------------\n")

    # Save to report
    save_report(proc_results, svc_results, total_risk, system_level)


# ========= REPORT WRITER ========= #

def save_report(proc_results, svc_results, total_risk, system_level):
    report_path = "reports/report.txt"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(report_path, "a") as f:
        f.write("\n\nAI SYSTEM ANALYSIS REPORT\n")
        f.write("=============================\n")
        f.write(f"Date: {now}\n\n")

        if not proc_results and not svc_results:
            f.write("No suspicious activity detected.\n")
        else:
            f.write("Detected Threats:\n")
            f.write("TYPE\tNAME\tLEVEL\tSCORE\n")
            f.write("---------------------------------\n")
            for r in proc_results + svc_results:
                f.write(f"{r[0]}\t{r[1]}\t{r[2]}\t{r[3]}\n")

        f.write("\n---------------------------------\n")
        f.write(f"Final Risk Score : {total_risk}\n")
        f.write(f"Final Threat Level : {system_level}\n")
        f.write("=================================\n")


if __name__ == "__main__":
    run_analyzer()
