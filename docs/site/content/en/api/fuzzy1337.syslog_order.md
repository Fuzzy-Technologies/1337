# Experimental retained syslog source order

`ViewRetainedSyslogOrder` verifies two to four individually selected original
receipts and source SHA-256 pins. The schema-one result includes original
source provenance, a UTC-ordered record projection, and a separate group
with original coordinates and status when UTC is unavailable. Equivalent
instants preserve input selection order and original record order.

::: fuzzy1337.syslog_order
