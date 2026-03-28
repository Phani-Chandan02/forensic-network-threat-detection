def compute_threat_score(row):

    score = 0

    if row["Stego_Suspected"]:
        score += 2

    if row["Encrypted_Suspected"]:
        score += 2

    if row["Timing_Stego"]:
        score += 3

    if row["ML_Anomaly"] == -1:
        score += 2

    return score



def classify_threat(score):

    if score >= 7:
        return "HIGH"

    elif score >= 4:
        return "MEDIUM"

    else:
        return "LOW"