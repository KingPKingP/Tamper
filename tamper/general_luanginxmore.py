#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def general_luanginxmore(payload):
    if payload:
        if payload:
            payload = re.sub(r"(?i)\bAND\b", "/*!50000AND*/", payload)
            payload = re.sub(r"(?i)\bOR\b", "/*!50000OR*/", payload)
            payload = re.sub(r"(?i)\bUNION\b", "/*!50000UNION*/", payload)
            payload = re.sub(r"(?i)\bSELECT\b", "/*!50000SELECT*/", payload)
    return payload
