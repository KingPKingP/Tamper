#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def mssql_misunion(payload):
    if payload:
        return re.sub(r"(?i)\bUNION\b", "UNI UNION ON", payload)
    return payload
