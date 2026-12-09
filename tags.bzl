"""Go build tag sets shared across native targets."""

MIHOMO_TAGS = [
    "no_easytier",
    "no_zerotier",
]

TAILSCALE_OMIT_TAGS = [
    "ts_omit_advertiseexitnode",
    "ts_omit_appconnectors",
    "ts_omit_aws",
    "ts_omit_capture",
    "ts_omit_clientmetrics",
    "ts_omit_clientupdate",
    "ts_omit_dbus",
    "ts_omit_debug",
    "ts_omit_debugeventbus",
    "ts_omit_drive",
    "ts_omit_gro",
    "ts_omit_identityfederation",
    "ts_omit_kube",
    "ts_omit_logtail",
    "ts_omit_netlog",
    "ts_omit_netstack",
    "ts_omit_networkmanager",
    "ts_omit_oauthkey",
    "ts_omit_peerapiclient",
    "ts_omit_peerapiserver",
    "ts_omit_posture",
    "ts_omit_relayserver",
    "ts_omit_resolved",
    "ts_omit_serve",
    "ts_omit_ssh",
    "ts_omit_syspolicy",
    "ts_omit_taildrop",
    "ts_omit_tailnetlock",
    "ts_omit_tpm",
    "ts_omit_useexitnode",
    "ts_omit_usermetrics",
    "ts_omit_webclient",
]

NATIVE_TAGS = MIHOMO_TAGS + TAILSCALE_OMIT_TAGS

NO_TAILNET_TAGS = MIHOMO_TAGS + [
    "no_tailnet",
]
