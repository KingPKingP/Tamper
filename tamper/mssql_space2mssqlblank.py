#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def mssql_space2mssqlblank(payload):
    if payload:
        retVal = payload
        for match in re.finditer(r"(?i)(?:AND|BETWEEN|INSERT|SELECT|DELETE|TRUNCATE|REPLACE|UPDATE|CREATE|ALTER|DROP|TRIGGER)\s", retVal):
            keyword = match.group(0)
            retVal = retVal.replace(keyword, keyword.replace(" ", "%0A"))
        return retVal
    return payload
