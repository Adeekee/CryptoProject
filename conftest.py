"""conftest.py — добавляет корень проекта в sys.path для pytest."""
import sys
import os

# Добавляем корень проекта в path, чтобы импортировать crypto_service
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
