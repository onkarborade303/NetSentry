tracker = {}

def detect(data, config):

    if data.get("port")!=22:
        return None

    src=data["src"]

    tracker[src]=tracker.get(src,0)+1

    if tracker[src]>=config["bruteforce_threshold"]:
        return f"BRUTE_FORCE_SSH from {src}"
