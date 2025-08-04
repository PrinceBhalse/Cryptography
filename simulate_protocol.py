import subprocess
import sys
from pathlib import Path


def run_script(script_name):
    print(f"\n🚀 Running: {script_name}")
    script_path = Path("src") / script_name
    result = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True)
    print(result.stdout)
    if result.stderr:
        print("❌ Error:\n", result.stderr)


if __name__ == "__main__":
    print("\n=== 🛡️ FULL CONTRACT EXCHANGE PROTOCOL SIMULATION ===")

    run_script("seller_to_hr.py")
    run_script("hr_to_buyer.py")
    run_script("buyer_to_hr.py")
    run_script("hr_to_seller.py")

    print("✅ All steps completed successfully.")
