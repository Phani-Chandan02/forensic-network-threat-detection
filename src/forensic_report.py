import pandas as pd

def generate_report(results, output_path):
    df = pd.DataFrame(results)
    df.to_csv(output_path, index=False)
    print(f"[+] Forensic Report Generated: {output_path}")
