#!/usr/bin/env python
# -*- coding:utf-8 -*-

import re


def mysql_infoschema2innodb(payload):
    if payload:
        return re.sub(r"(?i)information_schema\.(?:TABLES|COLUMNS)", r"mysql.innodb_table_stats", payload)
    return payload
