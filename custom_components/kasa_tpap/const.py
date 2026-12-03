"""Constants for Kasa TPAP."""

from datetime import timedelta

DOMAIN = "kasa_tpap"
CONF_MAC = "mac"
CONF_MODEL = "model"
CONF_OWNER = "owner"
UPDATE_INTERVAL = timedelta(seconds=15)
DISCOVERY_INTERVAL = timedelta(minutes=15)
