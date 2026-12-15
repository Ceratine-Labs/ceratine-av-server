#!/bin/sh
set -eu
case " ${RENEWED_DOMAINS:-} " in
  *' av.ceratine.com '*) /usr/sbin/nginx -t && /usr/bin/systemctl reload nginx ;;
esac
