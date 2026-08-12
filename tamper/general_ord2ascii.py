#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def general_ord2ascii(payload):
    if payload:
        return re.sub(r"(?i)\bORD\(", "ASCII(", payload)
    return payload
