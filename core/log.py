"""集中日志配置：写 logs/app.log（5MB 轮转，保留 3 份）。"""
import logging
import logging.handlers
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")

_configured = False


def setup(level=logging.INFO):
    global _configured
    logger = logging.getLogger("ipguard")
    if _configured:
        return logger
    os.makedirs(LOG_DIR, exist_ok=True)
    logger.setLevel(level)
    logger.propagate = False
    fmt = logging.Formatter(
        "%(asctime)s %(levelname)s [%(threadName)s] %(name)s: %(message)s")
    fh = logging.handlers.RotatingFileHandler(
        os.path.join(LOG_DIR, "app.log"), maxBytes=5 * 1024 * 1024,
        backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    _configured = True
    return logger


def get(name):
    setup()
    return logging.getLogger("ipguard." + name)
