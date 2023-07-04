#!/bin/sh

FW_DEFAULTS=/etc/amx/packet-interception/packet-interception.defaults
FW6_DEFAULTS=/etc/amx/packet-interception/packet-interception_ipv6.defaults

name="packet-interception"

case $1 in
    start|boot)
        ${name} -D /etc/amx/packet-interception/packet-interception.odl
        ;;
    stop|shutdown)
        if [ -f /var/run/${name}.pid ]; then
            kill `cat /var/run/${name}.pid`
        else
            killall ${name}
        fi
        ;;
    restart)
        $0 stop
        $0 start
        ;;
    *)
        echo "Usage : $0 [start|boot|stop|log]"
        ;;
esac
