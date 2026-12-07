# Troubleshooting a stopped local service

1. Compare `service-baseline.json`, `stopped-service.json`, and `service-restarted.json` from the lab. The baseline and restart used the same loopback endpoint.
2. Inspect `network.1.dns`, `network.1.tcp`, and `logs.1` in the stopped report. DNS succeeded, TCP was refused, and the log contained a startup error. No HTTP status was available because the transport connection failed.
3. Compare the controls. The DNS experiment failed before its TCP attempt. The HTTP 500 experiment completed TCP and received a response from the application. The baseline and restart returned HTTP 200. Outside the lab, still check bind addresses, network namespaces, firewall rules, and proxies.
4. Inspect local listeners with `ss -ltnp` in the service's namespace and read its startup logs with the appropriate account. Confirm service identity, expected port, and timing before manually restoring the service. Probe again and check for a 2xx response.

The operator deliberately stopped the service in the lab. For an unfamiliar incident, a startup message may be stale or unrelated. The rule therefore records a possible explanation.

## A port is occupied

The lab attempts a real duplicate bind and records the address-in-use result. Compare that log signature with the visible listeners in `network.1.listener`. For a real service, compare exact bind addresses, wildcards, IPv4 and IPv6, and the relevant namespace before deciding which service owns the port.

## HTTP responds slowly or returns 500

HTTP 500 confirms an application or intermediary answered the request. Inspect the health route and its dependencies. For a slow 2xx response, compare multiple timings. CPU or memory pressure at the same time is a possible association if the service shares the measured resources.
