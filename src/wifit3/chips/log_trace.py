"""A ``TRACE`` log level (below ``DEBUG``), logged with logger.log(TRACE, ...)."""

import logging

TRACE = 5
logging.addLevelName(TRACE, "TRACE")
