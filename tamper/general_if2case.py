#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def general_if2case(payload):
    if payload:
        return re.sub(r"(?i)\bIF\(([^,]+),([^,]+),([^)]+)\)", r"CASE WHEN \1 THEN \2 ELSE \3 END", payload)
    return payload
