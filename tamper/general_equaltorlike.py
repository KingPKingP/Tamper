#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def general_equaltorlike(payload):
    if payload:
        return re.sub(r"\s*=\s*", " LIKE ", payload)
    return payload
