def detect(data, config):

    if data.get("port")==53:
        return "DNS_ACTIVITY"
