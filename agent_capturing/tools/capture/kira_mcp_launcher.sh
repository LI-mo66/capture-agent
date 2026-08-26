#!/bin/bash
# kira-mcp 启动器: 用带 RapidOCR 的 venv python 跑 kira_mcp (MCP stdio 协议)
# Hermes config: mcp_servers.kira.command 指向本脚本, 不传 args
exec /Users/licktonli/.kira-venv/bin/python3.14 -m kira_mcp "$@"
