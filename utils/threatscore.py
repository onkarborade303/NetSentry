def score(alert):

    if "PORT_SCAN" in alert:
        return 5

    if "BRUTE" in alert:
        return 9

    if "SENSITIVE" in alert:
        return 6

    if "DNS" in alert:
        return 2

    return 1
