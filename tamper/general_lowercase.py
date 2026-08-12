#!/usr/bin/env python
__tamper_priority__ = 1
# -*- coding:utf-8 -*-

import os
import re
from lib.file import *

path = os.path.join(
	os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
	'db', 'statements.txt')

def general_lowercase(payload):
	# -- general -- #
	_payload = payload
	statements = readfile(path)
	if payload:
		for match in re.finditer(r'\b[A-Za-z]+\b',_payload):
			word = match.group()
			if word.upper() in statements:
				_payload = _payload.replace(word, word.lower())
	return _payload