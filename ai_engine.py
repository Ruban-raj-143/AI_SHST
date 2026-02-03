import re
from datetime import datetime

# ========= AI PORT KNOWLEDGE BASE ========= #

SAFE_PORTS = [22, 80, 443, 53]
DANGER_PORTS = [23, 4444, 1337, 6666, 5555, 3389, 5900]

def ai_port_analyze(port):
    if port in DANGER_PORTS:
        return "CRITICAL", 90
    elif port in SAFE_PORTS:
        return "SAFE", 10
    elif port > 1024:
        return "SUSPICIOUS", 50
    else:
        return "UNKNOWN", 30


# ========= DATA READER ========= #

def extract_ports(file_path):
    ports = set()
    try:
        with open(file_path, "r") as f:
            data = f.read()
            matches = re.findall(r':(\d+)', data)
            for p in matches:
                ports.add(int(p))
    except:
        print("Error reading ports log file")
    return ports


# ========= USER INPUT ========= #

def user_input_ports():
    user_data = input("Enter ports (comma separated) [example: 22,80,4444]: ")
    ports = set()
    for p in user_data.split(","):
        try:
            ports.add(int(p.strip()))
        except:
            pass
    return ports


# ========= REPORT GENERATOR ========= #

def generate_report(results, avg_risk, system_level):
    report_path = "reports/report.txt"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(report_path, "w") as f:
        f.write("AI-SHST SECURITY REPORT\n")
        f.write("=============================\n")
        f.write(f"Date: {now}\n\n")

        f.write("Detected Ports Analysis:\n")
        f.write("PORT\tRISK_LEVEL\tSCORE\n")
        f.write("---------------------------------\n")

        for r in results:
            f.write(f"{r[0]}\t{r[1]}\t\t{r[2]}\n")

        f.write("---------------------------------\n")
        f.write(f"System Risk Score : {avg_risk}\n")
        f.write(f"System Threat Level : {system_level}\n")
        f.write("=================================\n")

    print(f"\n📄 Report generated: {report_path}")


# ========= AI ENGINE ========= #

def run_ai_engine():

    print("\n==============================")
    print(" AI PORT RISK ANALYZER (AI-SHST)")
    print("==============================")
    print("1. Auto Scan Mode (ports.log)")
    print("2. Manual Input Mode (User ports)")
    
    choice = input("Choose mode (1/2): ")

    if choice == "1":
        file_path = "data/ports.log"
        ports = extract_ports(file_path)
    elif choice == "2":
        ports = user_input_ports()
    else:
        print("Invalid choice!")
        return

    if not ports:
        print("No ports detected!")
        return

    total_risk = 0
    results = []

    for port in sorted(ports):
        level, score = ai_port_analyze(port)
        total_risk += score
        results.append((port, level, score))

    avg_risk = total_risk // len(results)

    if avg_risk <= 20:
        system_level = "SAFE"
    elif avg_risk <= 40:
        system_level = "LOW RISK"
    elif avg_risk <= 60:
        system_level = "MEDIUM RISK"
    elif avg_risk <= 80:
        system_level = "HIGH RISK"
    else:
        system_level = "CRITICAL"

    # ===== OUTPUT ===== #
    print("\nDetected Ports & AI Risk Analysis:\n")
    print("PORT\tRISK_LEVEL\tSCORE")
    print("---------------------------------")

    for r in results:
        print(f"{r[0]}\t{r[1]}\t\t{r[2]}")

    print("\n---------------------------------")
    print(f"System Risk Score : {avg_risk}")
    print(f"System Threat Level : {system_level}")
    print("---------------------------------\n")

    # Generate report
    generate_report(results, avg_risk, system_level)


if __name__ == "__main__":
    run_ai_engine()
