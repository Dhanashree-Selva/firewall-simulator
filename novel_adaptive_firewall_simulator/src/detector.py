def classify(r):
    score = 0
    why = []
    packets = float(r.packets_per_sec)
    byte_rate = float(r.bytes_per_sec)
    port = int(r.dst_port)
    duration = float(r.flow_duration)
    if packets > 500:
        score += 50; why.append("very high packet rate")
    elif packets > 150:
        score += 25; why.append("elevated packet rate")
    if byte_rate > 50000:
        score += 30; why.append("very high byte rate")
    elif byte_rate > 10000:
        score += 15; why.append("elevated byte rate")
    if port in [23, 445, 3389, 4444]:
        score += 30; why.append("commonly sensitive destination port")
    if duration < 100 and packets > 100:
        score += 20; why.append("short flow with high packet rate")
    score = min(score, 100)
    label = "MALICIOUS" if score >= 80 else ("SUSPICIOUS" if score >= 40 else "NORMAL")
    return label, score, (", ".join(why) if why else "no configured heuristic indicators")
