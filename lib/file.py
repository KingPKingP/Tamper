#!/usr/bin/env python
# -*- coding:utf-8 -*-

__all__ = ["readfile"]

def readfile(path):
	if path:
		with open(path, 'r', encoding='utf-8') as f:
			return [line.strip() for line in f]
	return []
