#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def postgresql_dollarquote(payload):
    if payload:
        return re.sub(r"'([^']+)'", r"$$\1$$", payload)
    return payload
