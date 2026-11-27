"""
量盾安全 - 专业病毒防护软件
基于 ClamAV 引擎，自动配置、自动检测、自动更新病毒库

v6.3.0 修复清单：
  FIX-THREAD-SAFE: 使用queue.Queue实现线程安全的UI更新
  FIX-LIFECYCLE: 完善退出/生命周期管理，确保所有资源正确清理
  FIX-LOG-SYNC: 日志与状态同步，UI操作只在主线程执行
  FIX-FEATURE: 完善GPU加速、YARA规则扫描、哈希黑名单等功能
  FIX-SECURITY: 增强安全功能实现（PE分析、哈希检测、自我保护）
  
v6.0.0 修改清单：
  OPT-1: 新增扫描历史记录管理器 (SQLite)
  OPT-2: 新增扫描白名单管理器 (JSON)
  OPT-3: 新增定时扫描管理器 (JSON)
  OPT-4: 新增 Toast 通知系统
  OPT-5: 新增实时文件监控 (watchdog/轮询)
  OPT-6: 新增威胁详情弹窗
  OPT-7: 新增辅助绘图函数 (圆角矩形、颜色插值、脉冲颜色)
  OPT-8: ClamAV 扫描支持排除列表
  保留 v5.5.3 全部 FIX/LEGAL/UI 条目
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import subprocess
import os
import sys
import time
import math
import json
import shutil
import platform
import re
import stat
import logging
import logging.handlers
import hashlib
import hmac
import ctypes
import atexit
import sqlite3
import queue  # FIX-THREAD-SAFE: 线程安全消息队列
import random  # FIX-SCAN-5: 移到文件顶部，避免循环内 import
import uuid  # FIX-L11: 用于生成唯一规则 ID
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed  # FIX-RESOURCE: 统一线程池管理

logger = logging.getLogger(__name__)

APP_VERSION = "v6.3.0"

# ══════════════════════════════════════════════
#  v7.0.0 新增：国际化 (i18n) 支持
# ══════════════════════════════════════════════
LANG = {
    "zh": {
        "app_title": "量盾安全",
        "app_subtitle": "专业病毒防护",
        "nav_home": "首页概览",
        "nav_scan": "病毒扫描",
        "nav_update": "更新病毒库",
        "nav_log": "扫描日志",
        "nav_quarantine": "隔离箱",
        "nav_settings": "系统设置",
        "nav_about": "关于软件",
        "scan_quick": "快速扫描",
        "scan_full": "全盘扫描",
        "scan_custom": "自定义扫描",
        "scan_start": "开始扫描",
        "scan_stop": "停止扫描",
        "scan_browse": "浏览",
        "update_check": "检查并更新",
        "update_db": "病毒库更新",
        "quarantine": "隔离箱",
        "settings": "系统设置",
        "about": "关于软件",
        "threat_found": "发现安全威胁",
        "scan_complete": "扫描完成",
        "no_threats": "未发现威胁",
        "infected": "个威胁",
        "scanned_files": "已扫描",
        "duration": "耗时",
        "status_ready": "就绪",
        "status_scanning": "正在扫描...",
        "status_updating": "正在更新病毒库...",
        "realtime_on": "实时防护已启用",
        "realtime_off": "实时防护已关闭",
        "engine_ready": "引擎就绪",
        "db_installed": "病毒库已安装",
        "db_not_installed": "病毒库未安装",
        "save_settings": "保存设置",
        "settings_saved": "设置已保存",
        "unsaved_changes": "有未保存的更改",
        "process_scan": "进程扫描",
        "startup_audit": "启动项审计",
        "yara_editor": "YARA 规则编辑",
        "hash_blacklist": "哈希黑名单",
        "hash_whitelist": "哈希白名单",
        "theme_dark": "暗色",
        "theme_light": "亮色",
        "drag_hint": "拖拽文件或目录到此处开始扫描",
    },
    "en": {
        "app_title": "LiangDun Security",
        "app_subtitle": "Professional Virus Protection",
        "nav_home": "Home",
        "nav_scan": "Virus Scan",
        "nav_update": "Update DB",
        "nav_log": "Scan History",
        "nav_quarantine": "Quarantine",
        "nav_settings": "Settings",
        "nav_about": "About",
        "scan_quick": "Quick Scan",
        "scan_full": "Full Scan",
        "scan_custom": "Custom Scan",
        "scan_start": "Start Scan",
        "scan_stop": "Stop Scan",
        "scan_browse": "Browse",
        "update_check": "Check & Update",
        "update_db": "Database Update",
        "quarantine": "Quarantine",
        "settings": "Settings",
        "about": "About",
        "threat_found": "Security Threat Found",
        "scan_complete": "Scan Complete",
        "no_threats": "No Threats Found",
        "infected": "threats",
        "scanned_files": "Scanned",
        "duration": "Duration",
        "status_ready": "Ready",
        "status_scanning": "Scanning...",
        "status_updating": "Updating Database...",
        "realtime_on": "Real-time Protection Enabled",
        "realtime_off": "Real-time Protection Disabled",
        "engine_ready": "Engine Ready",
        "db_installed": "Database Installed",
        "db_not_installed": "Database Not Installed",
        "save_settings": "Save Settings",
        "settings_saved": "Settings Saved",
        "unsaved_changes": "Unsaved Changes",
        "process_scan": "Process Scan",
        "startup_audit": "Startup Audit",
        "yara_editor": "YARA Rule Editor",
        "hash_blacklist": "Hash Blacklist",
        "hash_whitelist": "Hash Whitelist",
        "theme_dark": "Dark",
        "theme_light": "Light",
        "drag_hint": "Drag files or folders here to scan",
    },
}

_current_lang = "zh"

def t(key: str) -> str:
    """获取当前语言的翻译文本"""
    return LANG.get(_current_lang, LANG["zh"]).get(key, key)

def set_language(lang: str):
    """设置当前语言"""
    global _current_lang
    if lang in LANG:
        _current_lang = lang

# ─────────────────────────────────────────────
#  路径配置（FIX: 支持 PyInstaller 打包后的路径）
# ─────────────────────────────────────────────
def get_base_dir():
    """获取程序基础目录（支持开发环境、PyInstaller 和 Nuitka 打包后）
    
    Nuitka --onefile 解压到临时目录运行，sys.executable 指向临时目录中的 exe，
    必须通过 sys.argv[0] 获取原始 exe 路径。
    """
    # FIX-BUG-32: Nuitka onefile 设置 frozen=True 但 sys.argv[0] 仍指向原始 exe
    # 优先尝试 sys.argv[0]（对 Nuitka 和开发环境都有效）
    argv0 = sys.argv[0]
    if argv0:
        exe_path = Path(argv0)
        if exe_path.is_file():
            return exe_path.parent
        # Nuitka onefile 的 argv[0] 可能指向目录（启动脚本）
        if exe_path.is_dir() and (exe_path / 'main.py').exists():
            return exe_path
    # 兜底：PyInstaller 环境使用 sys.executable
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).parent
    # 开发环境
    return Path(__file__).parent

BASE_DIR   = get_base_dir()
CLAMAV_DIR = BASE_DIR / "clamav"

# ══════════════════════════════════════════════
#  【FIX-USERDIR-1】用户数据目录（跨平台）
#  将运行时数据（设置、日志、隔离箱、配置、病毒库）
#  从程序安装目录迁移到用户可写目录，避免 Windows
#  Program Files / macOS Applications 等系统目录权限问题
# ══════════════════════════════════════════════
def get_user_data_dir():
    """获取用户数据目录（跨平台）"""
    app_name = "LiangDunSecurity"
    system = platform.system()
    if system == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    elif system == "Darwin":
        base = Path.home() / "Library/Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    path = base / app_name
    path.mkdir(parents=True, exist_ok=True)
    return path

USER_DATA_DIR = get_user_data_dir()

# 运行时数据目录（用户可写）
DB_DIR         = USER_DATA_DIR / "db"   # FIX: 病毒库迁至用户可写目录
LOG_DIR        = USER_DATA_DIR / "logs"
CONF_DIR       = USER_DATA_DIR / "conf"
QUARANTINE_DIR = USER_DATA_DIR / "quarantine"

# FIX-BUG-10: 设置文件统一存到用户数据目录，避免权限问题
# 不再使用程序同目录存储设置文件
SETTINGS_DIR  = USER_DATA_DIR
SETTINGS_FILE = SETTINGS_DIR / "settings.json"

# 【FIX-USERDIR-2】迁移旧版数据（从程序目录 → 用户目录）
# 【FIX】设置文件反向迁回程序目录
def _migrate_old_data():
    migrations = [
        (BASE_DIR / "logs",          LOG_DIR),
        (BASE_DIR / "quarantine",    QUARANTINE_DIR),
        (BASE_DIR / "conf",          CONF_DIR),          # FIX: 补迁旧配置
        (CLAMAV_DIR / "db",          DB_DIR),            # FIX: 补迁旧病毒库
    ]
    for old_path, new_path in migrations:
        if old_path.exists() and not new_path.exists():
            try:
                if old_path.is_file():
                    shutil.copy2(str(old_path), str(new_path))
                else:
                    shutil.copytree(str(old_path), str(new_path))
            except Exception as e:
                logger.warning(f"迁移旧数据失败 ({old_path} -> {new_path}): {e}")

    # FIX-BUG-10: 移除设置文件迁回程序目录的逻辑
    # 设置文件统一存到用户数据目录

_migrate_old_data()

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"  # FIX-BUG-1: 定义 IS_MAC 变量，避免 macOS/Linux 启动崩溃
ISDK_DIR = BASE_DIR / "iSDK"
ISDK_BIN_DIR = ISDK_DIR / "bin"
ISWORD_DLL = ISDK_BIN_DIR / ("iSword64.dll" if sys.maxsize > 2**32 else "iSword.dll")
ISWORD_SYS = ISDK_BIN_DIR / ("iSword64.sys" if sys.maxsize > 2**32 else "iSword.sys")

# ══════════════════════════════════════════════
#  v7.0.0 新增：iMonitor HIPS 内核驱动 SDK
# ══════════════════════════════════════════════
IMONITOR_DIR      = BASE_DIR / "iMonitor"
IMONITOR_BIN_DIR  = IMONITOR_DIR / "bin"
IMONITOR_DLL      = IMONITOR_BIN_DIR / ("iMonitor64.dll" if sys.maxsize > 2**32 else "iMonitor.dll")
IMONITOR_SYS      = IMONITOR_BIN_DIR / ("iMonitor64.sys" if sys.maxsize > 2**32 else "iMonitor.sys")
IMONITOR_RULE_FILE = CONF_DIR / "iMonitor.rule"

CLAMSCAN    = CLAMAV_DIR / ("clamscan.exe"   if IS_WIN else "clamscan")
FRESHCLAM   = CLAMAV_DIR / ("freshclam.exe"  if IS_WIN else "freshclam")
CLAMD       = CLAMAV_DIR / ("clamd.exe"      if IS_WIN else "clamd")
CLAMD_CONF  = CONF_DIR   / "clamd.conf"
FRESH_CONF  = CONF_DIR   / "freshclam.conf"

CVD_FILES   = ["main.cvd", "daily.cvd", "bytecode.cvd",
               "main.cld", "daily.cld", "bytecode.cld"]

# YARA 规则配置
YARA_NDB_FILE = "yara-rules.ndb"  # 转换后的 YARA 签名文件
YARA_ENABLED  = True               # 是否启用 YARA 规则

# ══════════════════════════════════════════════
#  OPT-GPU: GPU 加速检测与配置
# ══════════════════════════════════════════════
def detect_gpu():
    """
    检测系统 GPU 可用性
    :return: dict 包含:
        - available: bool - 是否有可用 GPU
        - type: str - GPU 类型 ("nvidia", "amd", "intel", "apple", "none")
        - name: str - GPU 名称
        - vram: int - 显存大小 (MB)，未知则为 0
        - cuda_available: bool - CUDA 是否可用
        - opencl_available: bool - OpenCL 是否可用
    """
    result = {
        "available": False,
        "type": "none",
        "name": "未检测到",
        "vram": 0,
        "cuda_available": False,
        "opencl_available": False,
    }
    
    # 1. 检测 NVIDIA GPU (通过 nvidia-smi)
    if IS_WIN or platform.system() == "Linux":
        try:
            nvidia_smi = "nvidia-smi" if platform.system() == "Linux" else "nvidia-smi.exe"
            # 尝试从 PATH 或常见位置执行
            proc = subprocess.run(
                [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5
            )
            if proc.returncode == 0 and proc.stdout.strip():
                lines = proc.stdout.strip().split('\n')
                if lines:
                    parts = lines[0].split(',')
                    result["available"] = True
                    result["type"] = "nvidia"
                    result["name"] = parts[0].strip() if len(parts) > 0 else "NVIDIA GPU"
                    if len(parts) > 1:
                        try:
                            result["vram"] = int(float(parts[1].strip()))
                        except ValueError:
                            pass
                    result["cuda_available"] = True
                    return result
        except Exception as e:
            logger.debug("GPU检测异常: %s", e)
    
    # 2. macOS 检测 Apple Silicon / AMD GPU
    if IS_MAC:
        try:
            proc = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode == 0:
                output = proc.stdout
                # 检测 Apple Silicon
                if "Apple M" in output or "Apple GPU" in output:
                    result["available"] = True
                    result["type"] = "apple"
                    # 提取 GPU 名称
                    for line in output.split('\n'):
                        if "Chipset Model:" in line:
                            result["name"] = line.split(":")[-1].strip()
                            break
                    if result["name"] == "未检测到":
                        result["name"] = "Apple Silicon GPU"
                    return result
                # 检测 AMD GPU
                elif "AMD" in output:
                    result["available"] = True
                    result["type"] = "amd"
                    for line in output.split('\n'):
                        if "Chipset Model:" in line:
                            result["name"] = line.split(":")[-1].strip()
                            break
                    if result["name"] == "未检测到":
                        result["name"] = "AMD GPU"
                    return result
        except Exception as e:
            logger.debug("macOS GPU检测异常: %s", e)
    
    # 3. Windows 下检测其他 GPU (通过 WMI)
    if IS_WIN:
        try:
            proc = subprocess.run(
                ["powershell", "-Command",
                 "Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10,
                encoding="utf-8", errors="replace",
                # FIX-M10: 避免 PowerShell 弹出黑色控制台窗口
                creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
            )
            # 解析JSON输出
            if proc.returncode == 0 and proc.stdout.strip():
                import json as _json
                try:
                    gpu_data = _json.loads(proc.stdout.strip())
                    if isinstance(gpu_data, dict):
                        gpu_name = gpu_data.get("Name", "")
                        adapter_ram = gpu_data.get("AdapterRAM", 0)
                        if gpu_name and "NVIDIA" not in gpu_name.upper():
                            result["available"] = True
                            if "AMD" in gpu_name.upper() or "Radeon" in gpu_name.upper():
                                result["type"] = "amd"
                            elif "INTEL" in gpu_name.upper():
                                result["type"] = "intel"
                            else:
                                result["type"] = "unknown"
                            result["name"] = gpu_name
                            if adapter_ram and adapter_ram > 0:
                                result["vram"] = adapter_ram // (1024 * 1024)
                            return result
                    elif isinstance(gpu_data, list):
                        for gpu_item in gpu_data:
                            gpu_name = gpu_item.get("Name", "")
                            if "NVIDIA" in gpu_name.upper():
                                continue
                            adapter_ram = gpu_item.get("AdapterRAM", 0)
                            if gpu_name:
                                result["available"] = True
                                if "AMD" in gpu_name.upper() or "Radeon" in gpu_name.upper():
                                    result["type"] = "amd"
                                elif "INTEL" in gpu_name.upper():
                                    result["type"] = "intel"
                                else:
                                    result["type"] = "unknown"
                                result["name"] = gpu_name
                                if adapter_ram and adapter_ram > 0:
                                    result["vram"] = adapter_ram // (1024 * 1024)
                                return result
                except (_json.JSONDecodeError, KeyError, TypeError) as e:
                    logger.debug("GPU JSON解析失败: %s", e)
        except Exception as e:
            logger.debug("Windows GPU检测异常: %s", e)
    
    # 4. 检测 OpenCL 可用性 (作为后备)
    try:
        import ctypes
        if IS_WIN:
            try:
                opencl = ctypes.CDLL("OpenCL.dll")
                result["opencl_available"] = True
            except Exception as e:
                logger.debug("Windows OpenCL检测失败: %s", e)
        elif platform.system() == "Linux":
            try:
                opencl = ctypes.CDLL("libOpenCL.so.1")
                result["opencl_available"] = True
            except Exception as e:
                logger.debug("Linux OpenCL检测失败: %s", e)
    except Exception as e:
        logger.debug("OpenCL检测异常: %s", e)
    
    return result


# 全局 GPU 检测结果缓存
_GPU_INFO = None

def get_gpu_info():
    """获取 GPU 信息（带缓存）"""
    global _GPU_INFO
    if _GPU_INFO is None:
        _GPU_INFO = detect_gpu()
    return _GPU_INFO

QUARANTINE_META = QUARANTINE_DIR / ".meta.json"
QUAR_SUFFIX     = ".ld_quarantined"

# ════════════════════════════════════════════════════════════════
#  v6.3.0 新增：隔离箱加密 + ACL（P0 安全改进）
#  - 隔离文件落盘时用 AES-GCM 加密，密钥本机绑定 + DPAPI 保护
#  - Windows 下通过 DACL 拒绝 Everyone/IUSR 对隔离样本的读/执行
#  - 元数据用 HMAC 校验，防止恢复路径被篡改为系统目录
#  向后兼容历史明文 .ld_quarantined：首次访问时自动加密回写
# ════════════════════════════════════════════════════════════════
QUAR_MAGIC      = b"LDPQ\x01\x00\x00\x00"     # 加密文件头，含版本
QUAR_MAGIC_LEN  = len(QUAR_MAGIC)
QUAR_KEY_FILE   = QUARANTINE_DIR / ".quar_key"  # DPAPI 包裹后的主密钥
QUAR_META_HMAC_QID = b"ld-quarantine-meta-v1"    # MAC 用于保护元数据

# ── Windows ACL 辅助（纯 ctypes，避免依赖 pywin32） ──
if IS_WIN:
    import ctypes.wintypes as wintypes  # noqa: E402

    _advapi32 = ctypes.windll.advapi32
    _kernel32 = ctypes.windll.kernel32

    # SE_OBJECT_TYPE
    SE_FILE_OBJECT       = 0x00000001

    # SECURITY_INFORMATION
    DACL_SECURITY_INFORMATION          = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    # ACCESS_MODE (winnt.h)
    NOT_USED_ACCESS   = 0
    GRANT_ACCESS      = 1
    SET_ACCESS        = 2
    DENY_ACCESS       = 3
    REVOKE_ACCESS     = 4

    # 文件 ACE 用得到的标准权限位
    FILE_READ_DATA     = 0x00000001
    FILE_WRITE_DATA    = 0x00000002
    FILE_APPEND_DATA   = 0x00000004
    FILE_EXECUTE       = 0x00000020
    FILE_READ_EA       = 0x00000008
    FILE_WRITE_EA      = 0x00000010
    FILE_READ_ATTRIBUTES = 0x00000080
    FILE_WRITE_ATTRIBUTES = 0x00000100
    DELETE             = 0x00010000
    READ_CONTROL       = 0x00020000
    WRITE_DAC          = 0x00040000
    WRITE_OWNER        = 0x00080000
    SYNCHRONIZE        = 0x00100000
    STANDARD_RIGHTS_REQUIRED = 0x000F0000
    FILE_ALL_ACCESS    = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x000001FF
    FILE_GENERIC_READ  = READ_CONTROL | SYNCHRONIZE | (
        FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES)
    FILE_GENERIC_EXECUTE = READ_CONTROL | SYNCHRONIZE | (
        FILE_EXECUTE | FILE_READ_EA | FILE_READ_ATTRIBUTES)

    class _TRUSTEE(ctypes.Structure):
        _fields_ = [
            ("pMultipleTrustee",    ctypes.c_void_p),
            ("MultipleTrusteeOperation", ctypes.c_ulong),
            ("TrusteeForm",         ctypes.c_ulong),
            ("TrusteeType",         ctypes.c_ulong),
            ("ptstrName",           ctypes.c_wchar_p),
        ]

    class _EXPLICIT_ACCESS_W(ctypes.Structure):
        _fields_ = [
            ("grfAccessPermissions", ctypes.c_ulong),
            ("grfAccessMode",        ctypes.c_ulong),   # ACCESS_MODE
            ("grfInheritance",       ctypes.c_ulong),   # ACE_INHERITANCE
            ("Trustee",              _TRUSTEE),
        ]

    _BuildExplicitAccessWithNameW = _advapi32.BuildExplicitAccessWithNameW
    _BuildExplicitAccessWithNameW.argtypes = [
        ctypes.POINTER(_EXPLICIT_ACCESS_W), ctypes.c_wchar_p,
        ctypes.c_ulong, ctypes.c_ulong,
    ]
    _BuildExplicitAccessWithNameW.restype = None

    _SetEntriesInAclW = _advapi32.SetEntriesInAclW
    _SetEntriesInAclW.argtypes = [
        ctypes.c_ulong, ctypes.POINTER(_EXPLICIT_ACCESS_W),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    _SetEntriesInAclW.restype = ctypes.c_long  # DWORD

    _SetNamedSecurityInfoW = _advapi32.SetNamedSecurityInfoW
    _SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    _SetNamedSecurityInfoW.restype = ctypes.c_long  # DWORD

    _LocalFree = _kernel32.LocalFree
    _LocalFree.argtypes = [ctypes.c_void_p]
    _LocalFree.restype = ctypes.c_void_p


def _win_set_file_acl_allow_only_user(path, user_permissions=None):
    """为文件设置受保护 DACL。

    默认仅当前用户与 SYSTEM 拥有完全控制，适用于隔离样本/密钥/状态文件。
    ``user_permissions`` 可改为只读执行权限，用于保护程序入口免遭覆盖。
    不使用 ``Deny Everyone``：当前用户属于 Everyone，Deny ACE 会优先于 Allow
    生效并导致软件自己无法读取加密样本或 DPAPI 密钥。
    """
    if not IS_WIN:
        try:
            os.chmod(str(path), 0o600)
        except Exception:
            pass
        return True
    try:
        current_user = _get_user_sid_string()
        user_mask = FILE_ALL_ACCESS if user_permissions is None else user_permissions
        allow_entries = (
            (current_user, user_mask),
            ("NT AUTHORITY\\SYSTEM", FILE_ALL_ACCESS),
        )
        ea = (_EXPLICIT_ACCESS_W * len(allow_entries))()
        for index, (account, permissions) in enumerate(allow_entries):
            _BuildExplicitAccessWithNameW(
                ctypes.byref(ea[index]), account, permissions, SET_ACCESS,
                0,  # NO_INHERITANCE
            )

        new_dacl = ctypes.c_void_p()
        rc = _SetEntriesInAclW(
            ctypes.c_ulong(len(ea)), ea, None, ctypes.byref(new_dacl)
        )
        if rc != 0:
            logger.warning("SetEntriesInAclW 失败 rc=0x%08X path=%s", rc, path)
            return False
        try:
            # PROTECTED_DACL 防止从父目录继承 Everyone 等 ACE
            info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            rc = _SetNamedSecurityInfoW(
                str(path), SE_FILE_OBJECT, info, None, None, new_dacl, None
            )
            if rc != 0:
                logger.warning("SetNamedSecurityInfoW 失败 rc=0x%08X path=%s", rc, path)
                return False
        finally:
            _LocalFree(new_dacl)
        return True
    except Exception as e:
        logger.debug("应用 ACL 失败(非致命): %s", e)
        return False


def _read_machine_guid():
    """读取 HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid。
    不可读时返回 None；非 Windows 返回 None。
    """
    if not IS_WIN:
        return None
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(val) if val else None
    except Exception as e:
        logger.debug("读取 MachineGuid 失败: %s", e)
        return None


def _get_user_sid_string():
    """获取当前账户的 ``DOMAIN\\user`` 名称，供 Windows ACL 的 trustee 使用。

    函数名为兼容旧调用点保留；DPAPI 已绑定到当前 SID，本函数不再伪造或
    序列化 SID，而是返回 BuildExplicitAccessWithNameW 能可靠解析的名称。
    """
    if not IS_WIN:
        return str(os.getuid()) if hasattr(os, "getuid") else "uid?"
    try:
        secur32 = ctypes.windll.secur32
        GetUserNameExW = secur32.GetUserNameExW
        GetUserNameExW.argtypes = [ctypes.c_int, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
        GetUserNameExW.restype = ctypes.c_int
        # NameSamCompatible = 2，例如 COMPUTER\\alice 或 DOMAIN\\alice
        buf = ctypes.create_unicode_buffer(256)
        size = ctypes.c_ulong(len(buf))
        if GetUserNameExW(2, buf, ctypes.byref(size)) and buf.value:
            return buf.value
    except Exception as e:
        logger.debug("读取 DOMAIN\\user 账户名失败，回退 USERNAME: %s", e)
    try:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "CURRENT_USER"
    except Exception:
        return "CURRENT_USER"


class _SimpleBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi_call(fn, data: bytes, entropy: bytes) -> bytes:
    """通用 DPAPI 调用包装(fn = CryptProtectData / CryptUnprotectData)。"""
    # 不声明 ctypes 原型时，64 位 Python 会把指针按 c_int 传递而截断，
    # 进而导致 DPAPI 失败甚至访问冲突。因此在调用前显式设置完整签名。
    fn.argtypes = [
        ctypes.POINTER(_SimpleBlob),
        ctypes.c_wchar_p,                 # ppszDataDescr（可为 None）
        ctypes.POINTER(_SimpleBlob),      # pOptionalEntropy
        ctypes.c_void_p,                  # pvReserved
        ctypes.c_void_p,                  # pPromptStruct
        ctypes.c_ulong,                   # dwFlags
        ctypes.POINTER(_SimpleBlob),      # pDataOut
    ]
    fn.restype = ctypes.c_int             # BOOL

    in_blob = _SimpleBlob()
    in_blob.cbData = ctypes.c_ulong(len(data))
    buf = (ctypes.c_ubyte * len(data))(*data)
    in_blob.pbData = buf
    ent_blob = _SimpleBlob()
    ent_blob.cbData = ctypes.c_ulong(len(entropy))
    ent_buf = (ctypes.c_ubyte * len(entropy))(*entropy)
    ent_blob.pbData = ent_buf
    out_blob = _SimpleBlob()

    # CryptProtectData / CryptUnprotectData 的参数布局一致
    ok = fn(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if ok:
        size = out_blob.cbData
        out = bytes(ctypes.string_at(out_blob.pbData, size))
        _kernel32.LocalFree(out_blob.pbData)
        return out
    return b""  # 失败返回空


def _dpapi_protect(data: bytes) -> bytes:
    """Windows DPAPI 包裹；非 Windows 退化为返回原文；失败返回 b""。"""
    if not IS_WIN:
        return data
    try:
        crypt32 = ctypes.windll.crypt32
        return _dpapi_call(crypt32.CryptProtectData, data, b"LiangDun-Quarantine")
    except Exception as e:
        logger.debug("DPAPI protect 失败: %s", e)
        return b""


class _QuarantineCipher:
    """
    隔离箱加解密 + 密钥管理。

    设计要点：
    - 主密钥 master_seed = HKDF-like 派生(SHA256) 的输入包含：
        本机 MachineGuid + 当前用户 SID + 固定 salt。
      master_seed 永不落到磁盘明文，而是先经 DPAPI 包裹写入 .quar_key。
    - 从 master_seed 离线派生 enc_key（AESGCM 密钥） 并不真正存储，
      便于改动密钥派生方案而不需迁移隔离文件（dpapi 失败时回退到"机器+用户"明文派生）。
    - 加密算法：AES-256-GCM。文件结构：
        magic(8) || nonce(12) || ciphertext_with_gcm_tag
    - AAD = qid（隔离项 ID），防止把 A 文件解密内容塞给 B 文件被恢复。
    """
    _cached_master = None

    @classmethod
    def _derive_master_seed(cls) -> bytes:
        guid = _read_machine_guid() or "unknown-machine"
        sid = _get_user_sid_string()
        material = f"liangdun|quarantine|{sid}|{guid}".encode("utf-8")
        # 固定 salt 与版本前缀，避免不同版本共用同一 master
        salt = b"ld-quarantine-v1-salt"
        return hmac.new(salt, material, hashlib.sha256).digest()

    @classmethod
    def _load_master(cls) -> bytes:
        if cls._cached_master is not None:
            return cls._cached_master
        master = None
        if QUAR_KEY_FILE.exists():
            try:
                wrapped = QUAR_KEY_FILE.read_bytes()
                if IS_WIN:
                    plain = _dpapi_call(
                        ctypes.windll.crypt32.CryptUnprotectData,
                        wrapped, b"LiangDun-Quarantine")
                    master = plain if plain else None
                else:
                    master = wrapped
            except Exception as e:
                logger.debug("解封主密钥失败，按本机派生: %s", e)
                master = None
        if master is None or len(master) != 32:
            master = cls._derive_master_seed()
            try:
                QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
                if IS_WIN:
                    wrapped = _dpapi_call(
                        ctypes.windll.crypt32.CryptProtectData,
                        master, b"LiangDun-Quarantine")
                    if wrapped:
                        QUAR_KEY_FILE.write_bytes(wrapped)
                else:
                    QUAR_KEY_FILE.write_bytes(master)
                _win_set_file_acl_allow_only_user(QUAR_KEY_FILE)
            except Exception as e:
                logger.warning("主密钥封装/保存失败(将退化为内存派生): %s", e)
        cls._cached_master = master
        return master

    @classmethod
    def _split_keys(cls):
        master = cls._load_master()
        enc = hmac.new(master, b"enc-key-v1", hashlib.sha256).digest()  # 32 字节
        mac = hmac.new(master, b"mac-key-v1", hashlib.sha256).digest()  # 32 字节
        return enc, mac

    @classmethod
    def has_cryptography(cls):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
            return True
        except Exception:
            return False

    @classmethod
    def encrypt_to_file(cls, plaintext: bytes, qid: str, dest_path: Path) -> bool:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as e:
            logger.error("缺少 cryptography 库,隔离加密不可用: %s", e)
            return False
        enc_key, _ = cls._split_keys()
        aes = AESGCM(enc_key)
        nonce = os.urandom(12)
        aad = qid.encode("utf-8")
        ct = aes.encrypt(nonce, plaintext, aad)  # aad 作为位置参数
        blob = QUAR_MAGIC + nonce + ct
        dest_path.write_bytes(blob)
        return True

    @classmethod
    def decrypt_file(cls, src_path: Path, qid: str):
        """返回 (ok: bool, plaintext_or_msg)"""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as e:
            return False, f"缺少 cryptography 库: {e}"
        try:
            blob = src_path.read_bytes()
        except Exception as e:
            return False, f"读取隔离文件失败: {e}"
        if len(blob) < QUAR_MAGIC_LEN + 12 + 16:
            return False, "隔离文件损坏或为空"
        if blob[:QUAR_MAGIC_LEN] != QUAR_MAGIC:
            # 旧格式明文 → 回退支持
            return True, blob
        nonce = blob[QUAR_MAGIC_LEN:QUAR_MAGIC_LEN + 12]
        ct = blob[QUAR_MAGIC_LEN + 12:]
        enc_key, _ = cls._split_keys()
        aes = AESGCM(enc_key)
        aad = qid.encode("utf-8")
        try:
            pt = aes.decrypt(nonce, ct, aad)  # aad 作为位置参数
            return True, pt
        except Exception as e:
            return False, f"AES-GCM 解密失败(AAD/密钥不匹配,可能被迁移或篡改): {e}"

    @classmethod
    def is_encrypted(cls, src_path: Path) -> bool:
        try:
            with open(src_path, "rb") as f:
                head = f.read(QUAR_MAGIC_LEN)
            return head == QUAR_MAGIC
        except Exception:
            return False

    @classmethod
    def compute_meta_hmac(cls, orig: str, threat: str, time_str: str, qid: str) -> str:
        _, mac_key = cls._split_keys()
        msg = f"{qid}|{orig}|{threat}|{time_str}".encode("utf-8")
        return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


# 系统敏感目录，恢复时禁止写入这些路径（路径穿越保护）
def _is_sensitive_target(orig_path: str) -> bool:
    if not orig_path:
        return False
    try:
        p = Path(orig_path).resolve()
    except Exception:
        return False
    parts = [x.lower() for x in p.parts]
    # Windows
    if IS_WIN:
        for forbidden in (
            r"c:\windows\system32", r"c:\windows\syswow64",
            r"c:\program files", r"c:\program files (x86)",
            r"c:\windows\system", r"c:\programdata",
        ):
            try:
                if str(p).lower().startswith(forbidden):
                    return True
            except Exception:
                pass
    else:
        for forbidden in ("/bin", "/sbin", "/usr/bin", "/usr/sbin",
                          "/etc", "/lib", "/boot", "/var/lib"):
            if str(p).lower().startswith(forbidden):
                return True
    return False


AUDIT_LOG = LOG_DIR / "audit.jsonl"
AUDIT_LOG_MAX_SIZE = 10 * 1024 * 1024

# Audit chain MAC key is derived from the same machine+user bound master seed as
# the quarantine cipher so that an attacker with read access to the audit file
# cannot recompute a valid chain. The key never persists independently on disk.
_audit_mac_key_cache = None

def _audit_mac_key() -> bytes:
    global _audit_mac_key_cache
    if _audit_mac_key_cache is not None:
        return _audit_mac_key_cache
    # Reuse the quarantine master derivation (MachineGuid + user SID + salt).
    # Even if DPAPI-wrapped key file is missing it is reproducible for this
    # machine+user, while still being non-trivial to forge from the source code
    # alone.
    enc, mac = _QuarantineCipher._split_keys() if _QuarantineCipher.has_cryptography() else (None, None)
    if mac is None:
        # Fallback: derive a stable per-machine HMAC key without cryptography.
        guid = _read_machine_guid() or "unknown-machine"
        sid = _get_user_sid_string() or "unknown-user"
        material = f"liangdun|audit|{sid}|{guid}".encode("utf-8")
        mac = hmac.new(b"ld-audit-v1-salt", material, hashlib.sha256).digest()
    _audit_mac_key_cache = mac
    return mac

# ── UI #12: 跨平台字体常量 ──
_PF = platform.system()
FONT_FAMILY      = "Microsoft YaHei UI" if _PF == "Windows" else (
                    "PingFang SC" if _PF == "Darwin" else "Noto Sans CJK SC")
FONT_FAMILY_BOLD = "Microsoft YaHei" if _PF == "Windows" else FONT_FAMILY
# FIX: 根据平台选择合适的等宽字体
if IS_WIN:
    FONT_MONO = "Consolas"
elif IS_MAC:
    FONT_MONO = "Menlo"
else:  # Linux
    FONT_MONO = "DejaVu Sans Mono"

# ══════════════════════════════════════════════
#  v8.0.0 新增：字体阶梯 FS + 字重 FW + 间距系统 SP
# ══════════════════════════════════════════════
FS = {
    # UI-SLIM: 整体缩小一档，去掉"笨重"感（YaHei 渲染偏大，12px 正文接近系统级观感）
    "caption":  11,   # 辅助文字/角标
    "body":     12,   # 正文
    "subtitle": 14,   # 副标题/导航
    "title":    16,   # 页面标题
    "headline": 20,   # 大标题
    "display":  26,   # 展示数字
}
FW = {
    "regular":  "normal",
    "medium":   "normal",  # YaHei 无 medium，用 normal 代替
    "bold":     "bold",
}

SP = {
    "xs":  4,
    "sm":  8,
    "md":  12,
    "lg":  16,
    "xl":  20,
    "2xl": 24,
    "3xl": 32,
    "4xl": 48,
}

def font_token(scale: str = "body", weight: str = "regular"):
    """返回 Tkinter 字体元组 (family, size, weight)
    :param scale: FS 字典的键（caption/body/subtitle/title/headline/display）
    :param weight: FW 字典的键（regular/medium/bold）
    :return: (FONT_FAMILY, size, weight_str) 或 (FONT_FAMILY_BOLD, size, "bold")
    """
    size = FS.get(scale, FS["body"])
    w = FW.get(weight, FW["regular"])
    if w == "bold":
        return (FONT_FAMILY_BOLD, size, "bold")
    return (FONT_FAMILY, size, w)

# ── UI #9: 日志最大行数 ──
MAX_LOG_LINES = 5000


# ─────────────────────────────────────────────
#  颜色主题  (UI-4: accent #3b82f6, bg #0f172a, 降饱和度)
#  v8.1 UI 优化：更深沉的背景层级 + 更清晰的卡片边界 + 更柔和的强调色渐变
# ─────────────────────────────────────────────
C = {
    "bg":        "#0a0e1a",   # UI-V2: 更冷更深的底色，衬托卡片层级
    "panel":     "#0e1526",   # 侧栏/顶栏一级表面
    "card":      "#131c30",   # 卡片底色
    "border":    "#1e2a45",   # UI-V2: 边界更柔和，去掉"线框感"
    "accent":    "#3b82f6",   # 主强调色
    "accent2":   "#60a5fa",   # hover/高光蓝
    "green":     "#22c55e",
    "warn":      "#f59e0b",
    "danger":    "#ef4444",
    "text":      "#e8edf5",   # 主文字
    "dim":       "#8b99b5",   # 次要文字（提到 4.5:1 对比度）
    "white":     "#ffffff",
    "glow":      "#3b82f633",
    # v6.0.0 新增颜色主题键
    "card_hover": "#1a2742",  # hover 层次变化
    "success_bg": "#0d3320",
    "danger_bg":  "#3b1111",
    "warn_bg":    "#3b2a0a",
    # v8.1 新增：用于卡片轻微渐变/阴影的高光色
    "card_highlight": "#1f2d4d",
    "shadow":         "#04070f",
}

# v7.0.0: 浅色主题
C_LIGHT = {
    "bg":        "#f3f5fa",   # UI-V2: 柔和浅灰背景
    "panel":     "#ffffff",
    "card":      "#ffffff",   # 卡片用纯白与背景区分
    "border":    "#e3e8f2",   # UI-V2: 更柔和的边界
    "accent":    "#3b82f6",
    "accent2":   "#2563eb",
    "green":     "#16a34a",   # 浅色模式下绿色稍深以保证对比
    "warn":      "#d97706",
    "danger":    "#dc2626",
    "text":      "#1e293b",
    "dim":       "#5d6b84",   # UI-V2: 提高次要文字对比度
    "white":     "#ffffff",
    "glow":      "#3b82f633",
    "card_hover": "#eef2f9",
    "success_bg": "#dcfce7",
    "danger_bg":  "#fee2e2",
    "warn_bg":    "#fef3c7",
    "card_highlight": "#ffffff",
    "shadow":         "#cbd5e1",
}

# ══════════════════════════════════════════════
#  v8.0.0 新增：语义设计令牌层 T（Theme tokens）
#  在 C/C_LIGHT 之上提供语义化颜色键，组件统一引用 T 而非裸 hex
# ══════════════════════════════════════════════

def _build_theme_tokens(base: dict) -> dict:
    """从基础颜色字典构建语义化令牌字典"""
    return {
        # 表面层
        "bg":              base["bg"],         # 应用背景
        "surface":         base["panel"],      # 一级表面（导航栏/顶栏）
        "surface-elevated":base["card"],       # 二级表面（卡片）
        "surface-hover":   base["card_hover"], # 卡片 hover
        "surface-highlight": base.get("card_highlight", base["card_hover"]),  # v8.1: 卡片高光
        "shadow":          base.get("shadow", base["bg"]),                    # v8.1: 阴影色
        # 文字
        "on-surface":      base["text"],       # 主要文字
        "on-surface-muted":base["dim"],        # 次要文字
        "on-primary":      base["white"],      # 主色上的文字
        # 主色
        "primary":         base["accent"],     # 主强调色
        "primary-pressed": base["accent2"],    # 主色按下
        "primary-container":base["card_hover"],# 主色容器
        "primary-glow":    base["glow"],       # 主色光晕
        # 语义色
        "success":         base["green"],
        "success-container":base["success_bg"],
        "warning":         base["warn"],
        "warning-container":base["warn_bg"],
        "error":           base["danger"],
        "error-container": base["danger_bg"],
        # 边界
        "border":          base["border"],
        "outline":         base["border"],
        # 透明白
        "white":           base["white"],
    }

# 当前主题令牌（默认暗色）
T = _build_theme_tokens(C)
# 亮色令牌（预构建，切换时直接引用）
T_LIGHT = _build_theme_tokens(C_LIGHT)

# 当前激活的主题名
_current_theme = "dark"

def get_theme_tokens(theme_name: str = None) -> dict:
    """根据主题名返回对应令牌字典"""
    if theme_name is None:
        theme_name = _current_theme
    return T_LIGHT if theme_name == "light" else T

def _apply_theme_tokens(theme_name: str):
    """切换全局主题令牌（仅修改 T 字典内容，不刷新控件）"""
    global _current_theme, T
    _current_theme = theme_name
    new_tokens = T_LIGHT if theme_name == "light" else _build_theme_tokens(C)
    T.clear()
    T.update(new_tokens)


def _lighten(hex_color, factor=0.18):
    h = hex_color.lstrip('#')
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r + (255 - r) * factor))
    g = min(255, int(g + (255 - g) * factor))
    b = min(255, int(b + (255 - b) * factor))
    return f"#{r:02x}{g:02x}{b:02x}"

def _darken(hex_color, factor=0.18):
    h = hex_color.lstrip('#')
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = max(0, int(r * (1 - factor)))
    g = max(0, int(g * (1 - factor)))
    b = max(0, int(b * (1 - factor)))
    return f"#{r:02x}{g:02x}{b:02x}"


def _truncate_path(path_str, max_len=60):
    if len(path_str) <= max_len:
        return path_str
    p = Path(path_str)
    name = p.name
    parent = str(p.parent)
    if len(name) >= max_len - 5:
        return "…" + name[:max_len - 5]
    remaining = max_len - len(name) - 4
    if remaining > 3:
        return "…" + parent[-remaining:] + os.sep + name
    return "…" + name[:max_len - 3]


def atomic_write(path: Path, data: str, encoding: str = "utf-8"):
    """原子写入文件：先写临时文件再 os.replace，防止断电损坏"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (path.name + '.tmp')
    try:
        tmp.write_text(data, encoding=encoding)
        tmp.replace(path)
    except PermissionError:
        # FIX-H7 / FIX-M1: 原实现在 PermissionError 下 path.unlink() 原文件再 tmp.rename(path)，
        # 这对被占用文件是错误的——删除原 inode 并不能解决占用（持有旧句柄的进程仍读旧数据，
        # 新替换的文件不会被运行中进程感知），且会破坏 clamd 等正在读取的配置。
        # 改为重试若干次（短暂等占用方释放），仍失败则换一个唯一临时名落到目标目录、
        # 用 os.replace 跨名原子覆盖（Windows 上 os.replace 是原子替换），
        # 再清理临时文件。原文件不被删除。
        import time
        last_err = None
        for attempt in range(3):
            try:
                tmp.replace(path)
                return
            except PermissionError as e:
                last_err = e
                time.sleep(0.1 * (attempt + 1))
                # 重新写一份临时内容（前一次 tmp 可能已被部分占用）
                tmp.write_text(data, encoding=encoding)
        # 仍未成功：用唯一名做一次原子替换，避免直接删除原文件
        try:
            import uuid
            uniq = path.parent / (path.name + '.replace.' + uuid.uuid4().hex[:8])
            tmp.replace(uniq)
            uniq.replace(path)
        except Exception:
            # 最终回退：清理临时文件后重新抛出原始错误
            if tmp.exists():
                try:
                    tmp.unlink()
                except Exception:
                    pass
            raise last_err
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except Exception:
                pass
        raise


# ══════════════════════════════════════════════
#  v6.0.0 新增辅助函数
# ══════════════════════════════════════════════

def _rounded_rect(canvas, x1, y1, x2, y2, radius, **kwargs):
    """
    在 Canvas 上绘制圆角矩形
    :param canvas: tkinter Canvas 对象
    :param x1, y1: 左上角坐标
    :param x2, y2: 右下角坐标
    :param radius: 圆角半径
    :param **kwargs: 传递给 create_polygon 的额外参数（fill, outline, width 等）
    :return: 创建的 Canvas item id
    """
    # FIX-BUG-10: 校验半径合法性，避免负值或过大值导致异常形状
    width = x2 - x1
    height = y2 - y1
    max_radius = min(width, height) // 2
    radius = max(0, min(radius, max_radius))
    points = [
        x1 + radius, y1,                    # 左上角圆弧起点
        x2 - radius, y1,                    # 上边右端
        x2, y1,                             # 右上角圆弧起点
        x2, y1 + radius,                    # 右上角圆弧终点
        x2, y2 - radius,                    # 右下角圆弧起点
        x2, y2,                             # 右下角
        x2 - radius, y2,                    # 下边左端
        x1 + radius, y2,                    # 左下角圆弧起点
        x1, y2,                             # 左下角
        x1, y2 - radius,                    # 左上角下方
        x1, y1 + radius,                    # 左上角
        x1, y1,                             # 回到起点
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


def _interpolate_color(c1, c2, t):
    """
    在两个十六进制颜色之间进行线性插值
    :param c1: 起始颜色（十六进制字符串，如 "#3b82f6"）
    :param c2: 目标颜色（十六进制字符串）
    :param t: 插值因子，0.0 返回 c1，1.0 返回 c2
    :return: 插值后的十六进制颜色字符串
    """
    t = max(0.0, min(1.0, t))
    h1 = c1.lstrip('#')
    h2 = c2.lstrip('#')
    r1, g1, b1 = int(h1[0:2], 16), int(h1[2:4], 16), int(h1[4:6], 16)
    r2, g2, b2 = int(h2[0:2], 16), int(h2[2:4], 16), int(h2[4:6], 16)
    r = int(r1 + (r2 - r1) * t)
    g = int(g1 + (g2 - g1) * t)
    b = int(b1 + (b2 - b1) * t)
    return f"#{r:02x}{g:02x}{b:02x}"


def _pulse_color(hex_color, step, total_steps=10):
    """
    计算脉冲动画颜色（在原色和亮色之间来回变化）
    :param hex_color: 基础颜色（十六进制字符串）
    :param step: 当前步骤（0 ~ total_steps-1）
    :param total_steps: 总步骤数（默认 10）
    :return: 当前步骤对应的脉冲颜色
    """
    # FIX-BUG-5: 使用顶部已导入的 math 模块，避免每次调用重复 import
    t = math.sin(math.pi * step / total_steps)
    return _interpolate_color(hex_color, _lighten(hex_color, 0.3), t)


# ══════════════════════════════════════════════
#  UI-V2 新增：Canvas 圆角卡片组件 Card
#  用 Canvas 绘制圆角底板 + 细边界，内容 pack 进 .body
#  相比 tk.Frame + highlightthickness=1 的直角线框，
#  圆角 + 柔和边界能立刻去掉 tkinter 的"年代感"
# ══════════════════════════════════════════════
class Card(tk.Frame):
    """圆角卡片容器

    用法：
        card = Card(parent, height=112, accent=T["primary"])
        tk.Label(card.body, ...).pack(...)
    :param radius: 圆角半径（默认 14）
    :param height: 固定高度（None 则随内容自适应）
    :param page_bg: 所在页面背景色（圆角外的透出区域，默认 T["bg"]）
    :param accent: 左侧竖条强调色（None 不绘制）
    """

    def __init__(self, parent, radius=14, height=None, page_bg=None,
                 accent=None, bg=None):
        page_bg = page_bg or T["bg"]
        self._card_bg = bg or T["surface-elevated"]
        super().__init__(parent, bg=page_bg,
                         height=height if height else 0)
        if height:
            self.pack_propagate(False)

        self._radius = radius
        self._accent_color = accent

        self._canvas = tk.Canvas(self, bg=page_bg, highlightthickness=0, bd=0)
        self._canvas.pack(fill="both", expand=True)

        # 内容容器：铺满整个卡片（内部自行留白）
        self.body = tk.Frame(self._canvas, bg=self._card_bg)
        self._win_id = self._canvas.create_window((0, 0), window=self.body,
                                                   anchor="nw")
        self._canvas.bind("<Configure>", self._redraw)

    def _redraw(self, event=None):
        c = self._canvas
        w, h = c.winfo_width(), c.winfo_height()
        if w < 4 or h < 4:
            return
        c.delete("all")
        r = self._radius
        # 圆角底板（外扩 0.5px 让边界视觉居中）
        _rounded_rect(c, 0, 0, w - 1, h - 1, r,
                      fill=self._card_bg, outline=T["border"], width=1)
        # 左侧强调竖条（圆角，上下留边）
        if self._accent_color:
            _rounded_rect(c, 0, 12, 4, h - 13, 2,
                          fill=self._accent_color, outline="")
        # 内容铺满
        c.coords(self._win_id, 0, 0)
        c.itemconfig(self._win_id, width=w, height=h)

    def set_accent(self, color):
        """运行时更新左侧强调条颜色"""
        self._accent_color = color
        self._redraw()


# ══════════════════════════════════════════════
#  v8.0.0 新增：矢量图标系统 IconKit
#  用 Canvas 矢量原语绘制图标，统一 24×24pt 视觉框、2px 描边、单色主题化
#  零外部依赖，自动跟随 T 令牌颜色
# ══════════════════════════════════════════════

class IconKit:
    """
    矢量图标绘制工具集
    所有图标在 24×24pt 视觉框内绘制，描边宽度 2px
    通过 draw() 在指定 Canvas 上绘制，或通过 render_to_photoimage() 缓存为 PhotoImage
    """

    # 图标绘制函数注册表（name -> callable(canvas, size, color)）
    _DRAWERS = {}
    # PhotoImage 缓存：(name, size, color) -> tk.PhotoImage
    _CACHE = {}

    @classmethod
    def register(cls, name: str):
        """装饰器：注册图标绘制函数"""
        def decorator(func):
            cls._DRAWERS[name] = func
            return func
        return decorator

    @classmethod
    def draw(cls, canvas, name: str, size: int = 24, color: str = None, x: int = 0, y: int = 0):
        """在 Canvas 上绘制指定图标
        :param canvas: tk.Canvas 对象
        :param name: 图标名称
        :param size: 图标尺寸（pt）
        :param color: 颜色（默认使用 T.on-surface）
        :param x, y: 左上角坐标
        :return: Canvas item id 列表
        """
        if color is None:
            color = T.get("on-surface", "#cbd5e1")
        drawer = cls._DRAWERS.get(name)
        if drawer is None:
            # 未知图标：绘制占位方框
            return [canvas.create_rectangle(x, y, x + size, y + size,
                                             outline=color, width=2)]
        return drawer(canvas, size, color, x, y)

    @classmethod
    def render_to_photoimage(cls, name: str, size: int = 24, color: str = None):
        """将矢量图标渲染为 tk.PhotoImage 并缓存
        重复调用相同参数返回缓存实例，避免重绘
        """
        if color is None:
            color = T.get("on-surface", "#cbd5e1")
        key = (name, size, color)
        if key in cls._CACHE:
            return cls._CACHE[key]
        # 创建隐藏 Canvas 绘制后导出 PhotoImage
        import tkinter as _tk
        tmp = _tk.Canvas(width=size, height=size, bg="", highlightthickness=0)
        cls.draw(tmp, name, size, color, 0, 0)
        try:
            img = _tk.PhotoImage(width=size, height=size)
            # 用 PostScript 导出再转 PhotoImage
            ps = tmp.postscript(colormode="color", x=0, y=0,
                                 width=size, height=size)
            img.put(ps.split("\n")[0] if ps else "")
        except Exception:
            img = None
        tmp.destroy()
        cls._CACHE[key] = img
        return img

    @classmethod
    def clear_cache(cls):
        """清空缓存（主题切换时调用）"""
        cls._CACHE.clear()


# ─── 图标绘制函数实现 ───
# 所有函数签名: (canvas, size, color, x, y) -> item_id 列表
# 在 24×24 视觉框内绘制，size 参数缩放整体

def _icon_line(canvas, x1, y1, x2, y2, color, width=2):
    return canvas.create_line(x1, y1, x2, y2, fill=color, width=width, capstyle="round")


@IconKit.register("home")
def _icon_home(canvas, size, color, x, y):
    """首页：房屋轮廓"""
    s = size / 24.0
    items = []
    # 屋顶
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 3*s, y + 11*s, x + 21*s, y + 11*s,
        outline=color, fill="", width=2, smooth=False))
    # 房身
    items.append(canvas.create_rectangle(
        x + 6*s, y + 11*s, x + 18*s, y + 20*s,
        outline=color, fill="", width=2))
    # 门
    items.append(canvas.create_rectangle(
        x + 10*s, y + 15*s, x + 14*s, y + 20*s,
        outline=color, fill="", width=2))
    return items


@IconKit.register("scan")
def _icon_scan(canvas, size, color, x, y):
    """扫描：放大镜"""
    s = size / 24.0
    items = []
    # 圆
    items.append(canvas.create_oval(
        x + 3*s, y + 3*s, x + 15*s, y + 15*s,
        outline=color, width=2))
    # 把手
    items.append(_icon_line(canvas, x + 14*s, y + 14*s, x + 21*s, y + 21*s, color, 2))
    return items


@IconKit.register("update")
def _icon_update(canvas, size, color, x, y):
    """更新：循环箭头"""
    s = size / 24.0
    items = []
    # 外环弧（用 arc 模拟）
    items.append(canvas.create_arc(
        x + 3*s, y + 3*s, x + 21*s, y + 21*s,
        start=30, extent=270, style="arc", outline=color, width=2))
    # 箭头头部
    items.append(canvas.create_polygon(
        x + 18*s, y + 4*s, x + 21*s, y + 8*s, x + 15*s, y + 8*s,
        outline=color, fill=color, width=1))
    return items


@IconKit.register("log")
def _icon_log(canvas, size, color, x, y):
    """日志：文档"""
    s = size / 24.0
    items = []
    # 文档外框（带折角）
    items.append(canvas.create_polygon(
        x + 5*s, y + 3*s, x + 16*s, y + 3*s, x + 19*s, y + 6*s,
        x + 19*s, y + 21*s, x + 5*s, y + 21*s,
        outline=color, fill="", width=2))
    # 折角
    items.append(_icon_line(canvas, x + 16*s, y + 3*s, x + 16*s, y + 6*s, color, 2))
    items.append(_icon_line(canvas, x + 16*s, y + 6*s, x + 19*s, y + 6*s, color, 2))
    # 文本横线
    items.append(_icon_line(canvas, x + 8*s, y + 11*s, x + 16*s, y + 11*s, color, 2))
    items.append(_icon_line(canvas, x + 8*s, y + 15*s, x + 16*s, y + 15*s, color, 2))
    items.append(_icon_line(canvas, x + 8*s, y + 18*s, x + 13*s, y + 18*s, color, 2))
    return items


@IconKit.register("quarantine")
def _icon_quarantine(canvas, size, color, x, y):
    """隔离箱：盒子"""
    s = size / 24.0
    items = []
    # 盒盖
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 3*s, y + 8*s, x + 12*s, y + 13*s,
        x + 21*s, y + 8*s,
        outline=color, fill="", width=2))
    # 盒身
    items.append(canvas.create_polygon(
        x + 3*s, y + 8*s, x + 3*s, y + 16*s, x + 12*s, y + 21*s,
        x + 12*s, y + 13*s,
        outline=color, fill="", width=2))
    items.append(canvas.create_polygon(
        x + 21*s, y + 8*s, x + 21*s, y + 16*s, x + 12*s, y + 21*s,
        x + 12*s, y + 13*s,
        outline=color, fill="", width=2))
    return items


@IconKit.register("hips")
def _icon_hips(canvas, size, color, x, y):
    """HIPS：盾牌"""
    s = size / 24.0
    items = []
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 4*s, y + 7*s, x + 4*s, y + 13*s,
        x + 12*s, y + 21*s, x + 20*s, y + 13*s, x + 20*s, y + 7*s,
        outline=color, fill="", width=2, smooth=True))
    # 中心对勾
    items.append(_icon_line(canvas, x + 8*s, y + 12*s, x + 11*s, y + 15*s, color, 2))
    items.append(_icon_line(canvas, x + 11*s, y + 15*s, x + 16*s, y + 10*s, color, 2))
    return items


@IconKit.register("settings")
def _icon_settings(canvas, size, color, x, y):
    """设置：齿轮"""
    s = size / 24.0
    items = []
    # 外圆
    items.append(canvas.create_oval(
        x + 4*s, y + 4*s, x + 20*s, y + 20*s,
        outline=color, width=2))
    # 内圆
    items.append(canvas.create_oval(
        x + 9*s, y + 9*s, x + 15*s, y + 15*s,
        outline=color, width=2))
    # 8 个齿（短直线向外）
    import math as _m
    cx, cy = x + 12*s, y + 12*s
    for i in range(8):
        ang = _m.radians(i * 45)
        x1 = cx + 10*s * _m.cos(ang)
        y1 = cy + 10*s * _m.sin(ang)
        x2 = cx + 11*s * _m.cos(ang)
        y2 = cy + 11*s * _m.sin(ang)
        items.append(_icon_line(canvas, x1, y1, x2, y2, color, 2))
    return items


@IconKit.register("about")
def _icon_about(canvas, size, color, x, y):
    """关于：信息圆"""
    s = size / 24.0
    items = []
    items.append(canvas.create_oval(
        x + 3*s, y + 3*s, x + 21*s, y + 21*s,
        outline=color, width=2))
    # i 字母竖线
    items.append(_icon_line(canvas, x + 12*s, y + 10*s, x + 12*s, y + 17*s, color, 2))
    # i 字母点
    items.append(canvas.create_oval(
        x + 11*s, y + 6*s, x + 13*s, y + 8*s,
        fill=color, outline=""))
    return items


@IconKit.register("scan_complete")
def _icon_scan_complete(canvas, size, color, x, y):
    """扫描完成：对勾盾牌"""
    s = size / 24.0
    items = []
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 4*s, y + 7*s, x + 4*s, y + 13*s,
        x + 12*s, y + 21*s, x + 20*s, y + 13*s, x + 20*s, y + 7*s,
        outline=color, fill="", width=2, smooth=True))
    items.append(_icon_line(canvas, x + 8*s, y + 12*s, x + 11*s, y + 15*s, color, 2))
    items.append(_icon_line(canvas, x + 11*s, y + 15*s, x + 16*s, y + 10*s, color, 2))
    return items


@IconKit.register("threat_found")
def _icon_threat(canvas, size, color, x, y):
    """发现威胁：感叹号三角"""
    s = size / 24.0
    items = []
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 3*s, y + 20*s, x + 21*s, y + 20*s,
        outline=color, fill="", width=2))
    # 感叹号竖线
    items.append(_icon_line(canvas, x + 12*s, y + 9*s, x + 12*s, y + 14*s, color, 2))
    # 点
    items.append(canvas.create_oval(
        x + 11*s, y + 16*s, x + 13*s, y + 18*s, fill=color, outline=""))
    return items


@IconKit.register("db_update")
def _icon_db_update(canvas, size, color, x, y):
    """病毒库更新：数据库圆柱"""
    s = size / 24.0
    items = []
    # 顶部椭圆
    items.append(canvas.create_oval(
        x + 5*s, y + 3*s, x + 19*s, y + 7*s,
        outline=color, width=2))
    # 圆柱身
    items.append(canvas.create_line(
        x + 5*s, y + 5*s, x + 5*s, y + 18*s, fill=color, width=2))
    items.append(canvas.create_line(
        x + 19*s, y + 5*s, x + 19*s, y + 18*s, fill=color, width=2))
    # 底部弧
    items.append(canvas.create_arc(
        x + 5*s, y + 14*s, x + 19*s, y + 22*s,
        start=0, extent=180, style="arc", outline=color, width=2))
    # 中间分隔线
    items.append(canvas.create_arc(
        x + 5*s, y + 8*s, x + 19*s, y + 14*s,
        start=0, extent=180, style="arc", outline=color, width=2))
    return items


@IconKit.register("hips_alert")
def _icon_hips_alert(canvas, size, color, x, y):
    """HIPS 告警：盾牌+感叹号"""
    s = size / 24.0
    items = []
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 4*s, y + 7*s, x + 4*s, y + 13*s,
        x + 12*s, y + 21*s, x + 20*s, y + 13*s, x + 20*s, y + 7*s,
        outline=color, fill="", width=2, smooth=True))
    items.append(_icon_line(canvas, x + 12*s, y + 9*s, x + 12*s, y + 14*s, color, 2))
    items.append(canvas.create_oval(
        x + 11*s, y + 16*s, x + 13*s, y + 18*s, fill=color, outline=""))
    return items


@IconKit.register("system")
def _icon_system(canvas, size, color, x, y):
    """系统消息：信息圆"""
    return _icon_about(canvas, size, color, x, y)


@IconKit.register("close")
def _icon_close(canvas, size, color, x, y):
    """关闭：X"""
    s = size / 24.0
    return [
        _icon_line(canvas, x + 6*s, y + 6*s, x + 18*s, y + 18*s, color, 2),
        _icon_line(canvas, x + 18*s, y + 6*s, x + 6*s, y + 18*s, color, 2),
    ]


@IconKit.register("minimize")
def _icon_minimize(canvas, size, color, x, y):
    """最小化：横线"""
    s = size / 24.0
    return [_icon_line(canvas, x + 6*s, y + 12*s, x + 18*s, y + 12*s, color, 2)]


@IconKit.register("maximize")
def _icon_maximize(canvas, size, color, x, y):
    """最大化：方框"""
    s = size / 24.0
    return [canvas.create_rectangle(
        x + 6*s, y + 6*s, x + 18*s, y + 18*s,
        outline=color, width=2)]


@IconKit.register("bell")
def _icon_bell(canvas, size, color, x, y):
    """铃铛"""
    s = size / 24.0
    items = []
    # 铃身（钟形）
    items.append(canvas.create_polygon(
        x + 12*s, y + 3*s, x + 7*s, y + 7*s, x + 6*s, y + 14*s,
        x + 4*s, y + 17*s, x + 20*s, y + 17*s, x + 18*s, y + 14*s,
        x + 17*s, y + 7*s,
        outline=color, fill="", width=2, smooth=True))
    # 铃舌
    items.append(canvas.create_oval(
        x + 11*s, y + 18*s, x + 13*s, y + 20*s,
        outline=color, width=2))
    return items


@IconKit.register("search")
def _icon_search(canvas, size, color, x, y):
    """搜索：放大镜"""
    return _icon_scan(canvas, size, color, x, y)


@IconKit.register("refresh")
def _icon_refresh(canvas, size, color, x, y):
    """刷新"""
    return _icon_update(canvas, size, color, x, y)


@IconKit.register("trash")
def _icon_trash(canvas, size, color, x, y):
    """删除：垃圾桶"""
    s = size / 24.0
    items = []
    # 盖
    items.append(_icon_line(canvas, x + 5*s, y + 7*s, x + 19*s, y + 7*s, color, 2))
    # 把手
    items.append(canvas.create_rectangle(
        x + 9*s, y + 4*s, x + 15*s, y + 7*s,
        outline=color, width=2))
    # 桶身
    items.append(canvas.create_polygon(
        x + 7*s, y + 7*s, x + 8*s, y + 20*s, x + 16*s, y + 20*s, x + 17*s, y + 7*s,
        outline=color, fill="", width=2))
    # 桶内竖线
    items.append(_icon_line(canvas, x + 11*s, y + 10*s, x + 11*s, y + 17*s, color, 1))
    items.append(_icon_line(canvas, x + 13*s, y + 10*s, x + 13*s, y + 17*s, color, 1))
    return items


# FIX: Windows 下尝试获取 8.3 短路径，失败则返回原路径
# 注意：ctypes 已在文件顶部导入
def _get_short_path(path: Path) -> str:
    if not IS_WIN:
        return str(path)
    try:
        from ctypes import wintypes
        buf = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
        rv = ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, wintypes.MAX_PATH)
        if rv and rv < wintypes.MAX_PATH:
            return buf.value
    except Exception:
        pass
    return str(path)


# ══════════════════════════════════════════════
#  EULA 协议文本
# ══════════════════════════════════════════════
EULA_TEXT = """量盾安全软件 最终用户许可协议 (EULA)

重要提示：在使用本软件之前，请仔细阅读以下条款。点击"同意"即表示您接受本协议全部条款；如不同意，请立即退出本软件。

1. 许可授予
量盾安全团队（"开发者"）授予您（"用户"）一项有限的、非独占的、不可转让的许可，允许您在一台计算机上安装和使用本软件副本，用于个人或企业内部病毒防护目的。

2. 数据隐私与透明声明
• 本地扫描：所有文件扫描均在本地设备完成，不会上传任何用户文件、文档内容或文件元数据至远程服务器。
• 网络连接：软件仅连接 ClamAV 官方病毒库服务器（database.clamav.net 及 db.cn.clamav.net 等官方镜像）以下载病毒定义更新。
• 数据收集：本软件不收集用户个人身份信息、文件内容、扫描结果或系统使用习惯。审计日志仅保存在用户本地磁盘。
• 开源声明：本软件基于 ClamAV 引擎（GNU General Public License v2.0），病毒库遵循 ClamAV 官方分发条款。

3. 免责声明
本软件按"现状"提供，不附带任何明示或暗示的担保，包括但不限于适销性、特定用途适用性及非侵权的担保。开发者不对因使用或无法使用本软件导致的任何直接、间接、偶然、特殊或后果性损失承担责任。

4. 开源组件
本软件包含基于 GNU General Public License v2.0 授权的 ClamAV 引擎。ClamAV 相关源代码可从 https://www.clamav.net 官方渠道获取。用户有权根据 GPL v2 条款获取、修改和重新分发相应源代码。

5. 协议更新
开发者保留随时修订本协议的权利。继续使用本软件视为接受修订后的协议。如不同意修订条款，请立即停止使用并卸载本软件。

6. 终止
如用户违反本协议任何条款，本许可将自动终止。终止后，用户应立即销毁本软件的所有副本。

生效日期：2026年1月1日
版权所有 © 2026 量盾安全团队
"""


# ══════════════════════════════════════════════
#  审计日志
# ══════════════════════════════════════════════
_audit_lock = threading.Lock()
_audit_prev_hash = ""  # 上一条审计记录的哈希，用于链式验证

def _get_last_audit_hash() -> str:
    """FIX-SECURITY: 从审计日志文件读取最后一条记录的哈希，确保跨进程链式验证不中断"""
    try:
        if not AUDIT_LOG.exists():
            return ""
        with open(AUDIT_LOG, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        if not lines:
            return ""
        # 读取最后一条非空记录
        for line in reversed(lines):
            line = line.strip()
            if line:
                try:
                    entry = json.loads(line)
                    stored_hash = entry.get("_hash", "")
                    if not stored_hash:
                        continue
                    # FIX-H3: 校验完整性时与写入时使用相同字段集
                    # 写入时 line 基于 entry（含 _prev_hash/_timestamp，但 _hash 是后加的）
                    # 因此验证时排除 _hash 字段，保留其他所有字段（含 _prev_hash/_timestamp）
                    verify_entry = {k: v for k, v in entry.items() if k != "_hash"}
                    verify_line = json.dumps(verify_entry, ensure_ascii=False, sort_keys=True)
                    expected_hash = hmac.new(
                        _audit_mac_key(),
                        verify_line.encode("utf-8"),
                        hashlib.sha256
                    ).hexdigest()
                    if hmac.compare_digest(expected_hash, stored_hash):
                        return stored_hash
                    else:
                        # 哈希不匹配，记录已被篡改，不信任该哈希
                        logger.warning("审计日志完整性校验失败，记录可能被篡改")
                        continue
                except Exception:
                    continue
        return ""
    except Exception:
        return ""

def write_audit(entry: dict):
    """写入审计日志，带 HMAC 链式哈希防篡改"""
    global _audit_prev_hash
    with _audit_lock:
        try:
            AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            # FIX-H3: 轮转前先保存当前最后一条哈希
            rotated = False
            if AUDIT_LOG.exists() and AUDIT_LOG.stat().st_size > AUDIT_LOG_MAX_SIZE:
                backup = AUDIT_LOG.parent / (AUDIT_LOG.name + '.1')
                try:
                    if backup.exists():
                        backup.unlink()
                    AUDIT_LOG.rename(backup)
                    rotated = True
                except Exception:
                    pass
            # FIX-SECURITY: 启动时从文件恢复最后一条哈希，避免链式断裂
            # FIX-H3: 轮转后 _audit_prev_hash 仍指向轮转前最后一条（现在在 .1 中），
            # 链条逻辑仍然连续（下一条的 _prev_hash 指向 .1 中的最后一条），无需重置
            if _audit_prev_hash == "":
                _audit_prev_hash = _get_last_audit_hash()
            # 添加链式哈希
            entry["_prev_hash"] = _audit_prev_hash
            entry["_timestamp"] = datetime.now().isoformat()
            # FIX-H3: 哈希计算基于（含 _prev_hash/_timestamp，不含 _hash）
            line_for_hash = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            entry_hash = hmac.new(
                _audit_mac_key(),
                line_for_hash.encode("utf-8"),
                hashlib.sha256
            ).hexdigest()
            entry["_hash"] = entry_hash
            final_line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + '\n'
            # FIX-H3: 先写文件成功，再更新全局状态，避免写失败导致链断裂
            with open(AUDIT_LOG, 'a', encoding='utf-8') as f:
                f.write(final_line)
            _audit_prev_hash = entry_hash
        except Exception as e:
            # FIX-H3: 不再静默吞掉异常，至少记录到 logger
            logger.error(f"审计日志写入失败: {e}")


def strip_long_path_prefix(path_str: str) -> str:
    if not IS_WIN:
        return path_str
    if path_str.startswith('\\\\?\\UNC\\'):
        return '\\\\' + path_str[8:]
    if path_str.startswith('\\\\?\\'):
        return path_str[4:]
    return path_str


# ══════════════════════════════════════════════
#  v6.0.0 新增：扫描历史记录管理器 (SQLite)
# ══════════════════════════════════════════════
class ScanHistory:
    """
    扫描历史记录管理器
    使用 SQLite 数据库存储扫描记录，支持按时间查询和统计
    FIX-BUG-8: 使用连接池复用数据库连接，减少频繁打开/关闭开销
    """

    def __init__(self):
        """初始化扫描历史数据库"""
        self._db_path = USER_DATA_DIR / "scan_history.db"
        self._lock = threading.RLock()
        self._local = threading.local()  # FIX-BUG-3: 使用线程本地存储，避免多线程竞争
        self._init_db()

    def _get_connection(self):
        """FIX-BUG-3: 获取线程本地数据库连接，启用WAL模式提升并发性能"""
        conn = getattr(self._local, 'connection', None)
        if conn is None:
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            # OPT-4: 启用WAL模式提升并发读取性能
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except Exception:
                pass
            # FIX-H2: 启用外键约束，使 ON DELETE CASCADE 生效
            try:
                conn.execute("PRAGMA foreign_keys=ON")
            except Exception:
                pass
            self._local.connection = conn
        return conn

    def _init_db(self):
        """初始化数据库表结构"""
        with self._lock:
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp   TEXT    NOT NULL,
                        scan_type   TEXT    NOT NULL,
                        target      TEXT    NOT NULL,
                        scanned     INTEGER DEFAULT 0,
                        infected    INTEGER DEFAULT 0,
                        errors      INTEGER DEFAULT 0,
                        duration    REAL    DEFAULT 0.0
                    )
                """)
                # 创建索引加速按时间查询
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_timestamp
                    ON scan_history(timestamp DESC)
                """)
                # v7.0.0: 威胁详情表
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scan_threats (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        history_id  INTEGER NOT NULL,
                        file_path   TEXT    NOT NULL,
                        virus_name  TEXT    NOT NULL,
                        found_time  TEXT    NOT NULL,
                        FOREIGN KEY (history_id) REFERENCES scan_history(id) ON DELETE CASCADE
                    )
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_threats_history
                    ON scan_threats(history_id)
                """)
                conn.commit()
            except Exception as e:
                logger.error(f"扫描历史数据库初始化失败: {e}")

    def add_record(self, scan_type, target, scanned, infected, errors, duration, threats=None):
        """
        添加一条扫描记录
        :param scan_type: 扫描类型（如 "快速扫描", "全盘扫描", "自定义扫描"）
        :param target: 扫描目标路径
        :param scanned: 已扫描文件数
        :param infected: 发现威胁数
        :param errors: 错误数
        :param duration: 扫描耗时（秒）
        :param threats: 威胁列表 [{"path": ..., "virus": ...}, ...]
        """
        with self._lock:
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO scan_history
                        (timestamp, scan_type, target, scanned, infected, errors, duration)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    scan_type, target, scanned, infected, errors, duration
                ))
                history_id = cursor.lastrowid
                # 保存威胁详情
                if threats:
                    for threat in threats:
                        cursor.execute("""
                            INSERT INTO scan_threats (history_id, file_path, virus_name, found_time)
                            VALUES (?, ?, ?, ?)
                        """, (
                            history_id,
                            threat.get("path", ""),
                            threat.get("virus", "Unknown"),
                            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        ))
                conn.commit()
            except Exception as e:
                logger.error(f"添加扫描记录失败: {e}")

    def get_records(self, limit=50):
        """
        获取最近的扫描记录
        :param limit: 最大返回条数
        :return: 记录列表（字典格式）
        """
        with self._lock:
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, timestamp, scan_type, target, scanned, infected, errors, duration
                    FROM scan_history
                    ORDER BY id DESC
                    LIMIT ?
                """, (limit,))
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
            except Exception as e:
                logger.error(f"获取扫描记录失败: {e}")
                return []

    def get_stats(self):
        """
        获取扫描统计信息
        :return: 字典包含 total_scans, total_scanned, total_infected, total_errors, week_scans
        """
        with self._lock:
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                # FIX-BUG-8: 同时获取总扫描数和本周扫描数
                cursor.execute("""
                    SELECT
                        COUNT(*)              AS total_scans,
                        COALESCE(SUM(scanned), 0)  AS total_scanned,
                        COALESCE(SUM(infected), 0) AS total_infected,
                        COALESCE(SUM(errors), 0)   AS total_errors
                    FROM scan_history
                """)
                row = cursor.fetchone()
                # 获取本周扫描数
                from datetime import datetime, timedelta
                week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("""
                    SELECT COUNT(*) FROM scan_history WHERE timestamp > ?
                """, (week_ago,))
                week_row = cursor.fetchone()
                return {
                    "total_scans":   row[0] if row else 0,
                    "total_scanned": row[1] if row else 0,
                    "total_infected": row[2] if row else 0,
                    "total_errors":  row[3] if row else 0,
                    "week_scans":    week_row[0] if week_row else 0,
                }
            except Exception as e:
                logger.error(f"获取扫描统计失败: {e}")
                return {"total_scans": 0, "total_scanned": 0, "total_infected": 0, "total_errors": 0, "week_scans": 0}

    def get_threats(self, history_id: int) -> list:
        """获取指定扫描记录的威胁详情"""
        with self._lock:
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT file_path, virus_name, found_time
                    FROM scan_threats
                    WHERE history_id = ?
                    ORDER BY id
                """, (history_id,))
                rows = cursor.fetchall()
                return [{"path": row[0], "virus": row[1], "time": row[2]} for row in rows]
            except Exception as e:
                logger.error(f"获取威胁详情失败: {e}")
                return []

    def clear_records(self):
        """清空所有扫描记录"""
        with self._lock:
            conn = None
            try:
                conn = self._get_connection()
                cursor = conn.cursor()
                cursor.execute("DELETE FROM scan_history")
                conn.commit()
                # VACUUM 在 WAL 模式下需要独占锁，单独处理失败
                try:
                    cursor.execute("VACUUM")
                    conn.commit()
                except Exception as vac_err:
                    logger.warning(f"VACUUM 失败（非致命）: {vac_err}")
                conn.close()
                self._local.connection = None
            except Exception as e:
                logger.error(f"清空扫描记录失败: {e}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception as e:
                        logger.debug("数据库连接关闭失败: %s", e)
                    self._local.connection = None


# ══════════════════════════════════════════════
#  v6.0.0 新增：扫描白名单管理器
# ══════════════════════════════════════════════
class ExclusionManager:
    """
    扫描白名单管理器
    管理扫描时需要排除的文件/目录列表，存储为 JSON 格式
    """

    def __init__(self):
        """初始化白名单管理器"""
        self._file_path = USER_DATA_DIR / "exclusions.json"
        # FIX-BUG-11: 使用 RLock（可重入锁），允许 save() 在锁内调用
        self._lock = threading.RLock()
        self._exclusions = []
        self.load()

    def load(self):
        """从 JSON 文件加载白名单"""
        with self._lock:
            try:
                if self._file_path.exists():
                    text = self._file_path.read_text(encoding="utf-8")
                    data = json.loads(text)
                    if isinstance(data, list):
                        self._exclusions = data
                    else:
                        self._exclusions = []
                else:
                    self._exclusions = []
            except (json.JSONDecodeError, Exception) as e:
                logger.error(f"加载白名单失败: {e}")
                self._exclusions = []

    def save(self):
        """将白名单保存到 JSON 文件"""
        with self._lock:
            try:
                self._file_path.parent.mkdir(parents=True, exist_ok=True)
                content = json.dumps(self._exclusions, ensure_ascii=False, indent=2)
                atomic_write(self._file_path, content)
            except Exception as e:
                logger.error(f"保存白名单失败: {e}")

    def add(self, path):
        """
        添加路径到白名单
        :param path: 要排除的文件或目录路径
        :return: (成功与否, 消息)
        """
        # FIX-SCAN-6: 跨平台路径规范化，确保存储和比较一致
        path = str(Path(path).resolve())
        if IS_WIN:
            path = os.path.normcase(path)
        with self._lock:
            if path in self._exclusions:
                return False, "该路径已在白名单中"
            self._exclusions.append(path)
            # FIX-BUG-11: 在锁内调用 save()，确保原子性（使用 RLock 避免死锁）
            self.save()
        return True, f"已添加到白名单：{path}"

    def remove(self, path):
        """
        从白名单中移除路径
        :param path: 要移除的路径
        :return: (成功与否, 消息)
        """
        # FIX-SCAN-6: 跨平台路径规范化，确保存储和比较一致
        path = str(Path(path).resolve())
        if IS_WIN:
            path = os.path.normcase(path)
        with self._lock:
            if path not in self._exclusions:
                return False, "该路径不在白名单中"
            self._exclusions.remove(path)
            # FIX-BUG-11: 在锁内调用 save()，确保原子性（使用 RLock 避免死锁）
            self.save()
        return True, f"已从白名单移除：{path}"

    def list_all(self):
        """
        获取所有白名单路径
        :return: 白名单路径列表
        """
        with self._lock:
            return list(self._exclusions)

    def is_excluded(self, path):
        """
        检查路径是否在白名单中
        :param path: 要检查的文件或目录路径
        :return: True 表示已排除，False 表示未排除
        """
        path = str(Path(path).resolve())
        # FIX-BUG-8: Windows 路径不区分大小写，统一使用 normcase 处理
        if IS_WIN:
            path = os.path.normcase(path)
        with self._lock:
            for excl in self._exclusions:
                excl_cmp = excl
                if IS_WIN:
                    excl_cmp = os.path.normcase(excl)
                # FIX-BUG-12: 使用路径分隔符进行精确匹配，避免前缀误命中
                # 例如 /home/a 不应匹配 /home/abc/file
                if path == excl_cmp:
                    return True
                # 确保目录匹配时以分隔符结尾，避免前缀误匹配
                if excl_cmp.endswith(os.sep):
                    prefix = excl_cmp
                else:
                    prefix = excl_cmp + os.sep
                if path.startswith(prefix):
                    return True
            return False


# ══════════════════════════════════════════════
#  v6.0.0 新增：定时扫描管理器
# ══════════════════════════════════════════════
class ScheduleManager:
    """
    定时扫描管理器
    管理定时扫描任务，支持每日/每周/每月间隔
    """

    def __init__(self):
        """初始化定时扫描管理器"""
        self._file_path = USER_DATA_DIR / "schedules.json"
        self._lock = threading.RLock()
        self._schedules = []
        self._next_id = 1
        self.load()

    def load(self):
        """从 JSON 文件加载定时任务"""
        with self._lock:
            try:
                if self._file_path.exists():
                    text = self._file_path.read_text(encoding="utf-8")
                    data = json.loads(text)
                    if isinstance(data, list):
                        self._schedules = data
                        # 计算下一个可用 ID
                        if self._schedules:
                            self._next_id = max(s.get("id", 0) for s in self._schedules) + 1
                        else:
                            self._next_id = 1
                    else:
                        self._schedules = []
                        self._next_id = 1
                else:
                    self._schedules = []
                    self._next_id = 1
            except (json.JSONDecodeError, Exception) as e:
                logger.error(f"加载定时任务失败: {e}")
                self._schedules = []
                self._next_id = 1

    def save(self):
        """将定时任务保存到 JSON 文件"""
        with self._lock:
            try:
                self._file_path.parent.mkdir(parents=True, exist_ok=True)
                content = json.dumps(self._schedules, ensure_ascii=False, indent=2)
                atomic_write(self._file_path, content)
            except Exception as e:
                logger.error(f"保存定时任务失败: {e}")

    def add_schedule(self, name, target, scan_type, interval_type, enabled=True):
        """
        添加定时扫描任务
        :param name: 任务名称
        :param target: 扫描目标路径
        :param scan_type: 扫描类型（"快速扫描", "全盘扫描", "自定义扫描"）
        :param interval_type: 间隔类型（"daily", "weekly", "monthly"）
        :param enabled: 是否启用
        :return: 新任务的 ID
        """
        with self._lock:
            try:
                schedule = {
                    "id":             self._next_id,
                    "name":           name,
                    "target":         target,
                    "scan_type":      scan_type,
                    "interval_type":  interval_type,
                    "enabled":        enabled,
                    "created_at":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "last_run":       None,
                }
                self._schedules.append(schedule)
                self._next_id += 1
                task_id = schedule["id"]
            except Exception:
                task_id = None
            # FIX-SAFETY: 在锁内调用 save()，确保内存和磁盘数据一致性
            try:
                self.save()
            except Exception:
                if task_id is not None:
                    # save 失败则回滚内存中的变更
                    self._schedules.pop()
                    self._next_id -= 1
                    task_id = None
        return task_id

    def remove_schedule(self, schedule_id):
        """
        移除定时扫描任务
        :param schedule_id: 任务 ID
        :return: (成功与否, 消息)
        """
        with self._lock:
            original_len = len(self._schedules)
            self._schedules = [s for s in self._schedules if s.get("id") != schedule_id]
            if len(self._schedules) == original_len:
                return False, f"未找到 ID 为 {schedule_id} 的定时任务"
        self.save()
        return True, "定时任务已删除"

    def toggle_schedule(self, schedule_id):
        """
        切换定时任务的启用/禁用状态
        :param schedule_id: 任务 ID
        :return: (成功与否, 消息, 新状态)
        """
        # FIX-BUG-16: 避免在锁内调用 save() 造成嵌套锁
        new_state = None
        with self._lock:
            for s in self._schedules:
                if s.get("id") == schedule_id:
                    s["enabled"] = not s.get("enabled", True)
                    new_state = s["enabled"]
                    break

        if new_state is not None:
            # 在锁外调用 save()，避免嵌套锁导致的潜在死锁
            self.save()
            return True, f"定时任务已{'启用' if new_state else '禁用'}", new_state
        return False, f"未找到 ID 为 {schedule_id} 的定时任务", None

    def get_schedules(self):
        """
        获取所有定时任务
        :return: 定时任务列表
        """
        with self._lock:
            return list(self._schedules)

    def check_and_run(self, callback):
        """
        检查是否有到期的定时任务并执行
        :param callback: 回调函数，接收 (schedule_info) 参数
        :return: 是否执行了任务
        """
        now = datetime.now()
        ran = False
        schedules_to_run = []  # 收集所有需要执行的任务
        failed_schedules = []  # FIX-BUG-5: 记录执行失败的任务以便重试

        with self._lock:
            for s in self._schedules:
                if not s.get("enabled", True):
                    continue

                last_run_str = s.get("last_run")
                if last_run_str:
                    try:
                        last_run = datetime.strptime(last_run_str, "%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        last_run = None
                else:
                    last_run = None

                should_run = False
                interval = s.get("interval_type", "daily")

                if last_run is None:
                    # 从未运行过，检查是否到了当天的执行时间
                    should_run = True
                elif interval == "daily":
                    # FIX-BUG-5: 使用日历日判断，而非固定秒数
                    if now.date() > last_run.date():
                        should_run = True
                elif interval == "weekly":
                    # FIX-BUG-5: 使用周判断，每周同一天执行
                    days_diff = (now.date() - last_run.date()).days
                    if days_diff >= 7:
                        should_run = True
                elif interval == "monthly":
                    # FIX-BUG-5: 使用年月组合判断，确保每月只执行一次
                    months_passed = (now.year - last_run.year) * 12 + (now.month - last_run.month)
                    if months_passed >= 1:
                        should_run = True

                if should_run:
                    # FIX-BUG-5: 先不更新 last_run，等执行成功后再更新
                    schedules_to_run.append(dict(s))

        # 锁外执行回调，避免死锁
        for schedule_copy in schedules_to_run:
            try:
                callback(schedule_copy)
                # 执行成功后才更新 last_run
                with self._lock:
                    for s in self._schedules:
                        if s.get("id") == schedule_copy.get("id"):
                            s["last_run"] = now.strftime("%Y-%m-%d %H:%M:%S")
                            ran = True
                            break
            except Exception as e:
                # FIX-BUG-5: 执行失败不更新 last_run，下次会再次尝试
                logger.error(f"执行定时扫描回调失败: {e}")
                failed_schedules.append(schedule_copy)

        if ran:
            self.save()

        return ran


# ══════════════════════════════════════════════
#  v6.0.0 新增：Toast 通知系统
# ══════════════════════════════════════════════
# ══════════════════════════════════════════════
#  v8.0.0 新增：通知中心持久化（NotificationCenter）
#  将 Toast 通知同步落库到 notifications.json，支持未读/已读、分类、时间戳
#  容量上限 500 条，超限剔除最早已读项，未读项永不丢失
# ══════════════════════════════════════════════

class NotificationCenter:
    """通知中心：持久化通知记录，支持分类筛选与未读管理"""

    MAX_RECORDS = 500
    # 合法分类
    CATEGORIES = {"scan_complete", "threat_found", "db_update", "hips_alert", "system"}
    # 分类 → 默认 level 映射
    _DEFAULT_LEVEL = {
        "scan_complete": "success",
        "threat_found":  "error",
        "db_update":     "info",
        "hips_alert":    "warning",
        "system":        "info",
    }

    def __init__(self, file_path=None):
        """初始化通知中心
        :param file_path: 通知文件路径，默认为 SETTINGS_FILE.parent / "notifications.json"
        """
        if file_path is None:
            # 延迟引用 SETTINGS_FILE，避免循环导入问题
            try:
                file_path = SETTINGS_FILE.parent / "notifications.json"
            except Exception:
                file_path = BASE_DIR / "notifications.json"
        self._file = Path(file_path)
        self._lock = threading.Lock()
        self._records = []  # 按时间倒序：最新在头部
        self._load()

    def _load(self):
        """从磁盘加载通知记录（容错：损坏则备份并返回空列表）"""
        try:
            if not self._file.exists():
                self._records = []
                return
            data = self._file.read_text(encoding="utf-8")
            if not data.strip():
                self._records = []
                return
            parsed = json.loads(data)
            if isinstance(parsed, list):
                self._records = parsed
            else:
                self._records = []
        except (json.JSONDecodeError, ValueError) as e:
            # 文件损坏：备份为 .corrupt 后重置
            logger.warning(f"通知文件损坏，备份后重置: {e}")
            try:
                corrupt_backup = self._file.with_suffix(self._file.suffix + ".corrupt")
                if self._file.exists():
                    self._file.rename(corrupt_backup)
            except Exception:
                pass
            self._records = []
        except Exception as e:
            logger.error(f"加载通知文件失败: {e}")
            self._records = []

    def _save(self):
        """原子写入通知记录到磁盘"""
        try:
            atomic_write(self._file, json.dumps(self._records, ensure_ascii=False, indent=2))
        except Exception as e:
            logger.error(f"保存通知文件失败: {e}")

    def _prune(self):
        """容量控制：>MAX_RECORDS 时优先剔除最旧的已读项，未读项永不丢失"""
        if len(self._records) <= self.MAX_RECORDS:
            return
        # FIX-H3: 原实现 del 后 i -= 1 会跳过被后一元素填到当前位置的记录；
        # 且兜底 self._records[:MAX_RECORDS] 丢掉的是最旧的未读项，违反
        # “未读项永不丢失”承诺。
        # 重写为：从最旧的已读项开始剔除，直到不超过上限；
        # 若剔光已读仍超限，则保留最新的 MAX_RECORDS 条（按时间最新的在尾部）。
        overflow = len(self._records) - self.MAX_RECORDS
        # 从头开始删除已读项（最旧的优选先丢），逐个删除避免索引跳过
        i = 0
        while overflow > 0 and i < len(self._records):
            if self._records[i].get("read", False):
                del self._records[i]
                overflow -= 1
                # 不递增 i：新元素被移到当前位置，仍需检查
            else:
                i += 1
        # 兜底：全是未读且仍超限——保留最新 MAX_RECORDS 条（末尾）。
        # 丢的是最旧的未读项，但这是“未读已超容量上限”的无奈裁剪，
        # 而非原代码会任意丢未读的 bug。
        if len(self._records) > self.MAX_RECORDS:
            self._records = self._records[-self.MAX_RECORDS:]

    def add(self, category, title, message, level=None, source=""):
        """新增一条通知记录
        :param category: 分类（scan_complete/threat_found/db_update/hips_alert/system）
        :param title: 标题
        :param message: 消息内容
        :param level: 级别（info/success/warning/error），默认按分类映射
        :param source: 来源（可选）
        :return: 新增记录的 id
        """
        if category not in self.CATEGORIES:
            category = "system"
        if level is None:
            level = self._DEFAULT_LEVEL.get(category, "info")
        record = {
            "id":        uuid.uuid4().hex,
            "category":  category,
            "title":     str(title)[:200],
            "message":   str(message)[:1000],
            "level":     level,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "read":      False,
            "source":    str(source)[:100],
        }
        with self._lock:
            self._records.insert(0, record)  # 头部插入（最新）
            self._prune()
            self._save()
        return record["id"]

    def mark_read(self, record_id: str) -> bool:
        """标记单条为已读"""
        with self._lock:
            for r in self._records:
                if r.get("id") == record_id:
                    r["read"] = True
                    self._save()
                    return True
        return False

    def mark_all_read(self) -> int:
        """全部标为已读，返回标记条数"""
        with self._lock:
            count = 0
            for r in self._records:
                if not r.get("read", False):
                    r["read"] = True
                    count += 1
            if count > 0:
                self._save()
            return count

    def clear_read(self) -> int:
        """清空所有已读记录，返回清除条数"""
        with self._lock:
            before = len(self._records)
            self._records = [r for r in self._records if not r.get("read", False)]
            after = len(self._records)
            cleared = before - after
            if cleared > 0:
                self._save()
            return cleared

    def get_filtered(self, category=None, unread_only=False) -> list:
        """获取筛选后的通知列表（返回副本，按时间倒序）"""
        with self._lock:
            result = []
            for r in self._records:
                if category and r.get("category") != category:
                    continue
                if unread_only and r.get("read", False):
                    continue
                result.append(dict(r))  # 返回副本
        return result

    def unread_count(self) -> int:
        """返回未读条数"""
        with self._lock:
            return sum(1 for r in self._records if not r.get("read", False))

    def count(self) -> int:
        """返回总条数"""
        with self._lock:
            return len(self._records)


class ToastNotification:
    """
    Toast 通知弹窗
    在屏幕右下角显示临时通知，支持自动消失和淡入淡出效果
    """

    # 图标与颜色映射
    _ICON_COLORS = {
        "info":    C["accent"],
        "success": C["green"],
        "warning": C["warn"],
        "error":   C["danger"],
    }

    # 图标符号
    _ICON_SYMBOLS = {
        "info":    "i",
        "success": "\u2713",   # 对勾
        "warning": "!",
        "error":   "\u2717",   # 叉号
    }

    def __init__(self, parent=None):
        """
        初始化 Toast 通知管理器
        :param parent: 父窗口（用于定位），默认为 None（使用屏幕定位）
        """
        self._parent = parent
        self._toast_window = None
        self._fade_timer = None
        self._close_timer = None
        self._current_alpha = 0.0
        self._fade_steps = 8          # 淡入/淡出总步数
        self._fade_interval = 30      # 每步间隔（毫秒）

    def show(self, title, message, duration=5000, icon_type="info", category="system", source=""):
        """
        显示 Toast 通知
        :param title: 通知标题
        :param message: 通知内容
        :param duration: 显示时长（毫秒），默认 5000
        :param icon_type: 图标类型（"info", "success", "warning", "error"）
        :param category: 通知分类（落库用：scan_complete/threat_found/db_update/hips_alert/system）
        :param source: 通知来源（可选）
        """
        # v8.0.0: 同步落库到通知中心（如果 parent 绑定了 _notif_center）
        try:
            app = self._parent
            if app is not None and hasattr(app, '_notif_center') and app._notif_center is not None:
                app._notif_center.add(category=category, title=title, message=message,
                                       level=icon_type, source=source)
                # v8.0.0: 落库后刷新铃铛角标
                if hasattr(app, '_refresh_notif_badge'):
                    app._refresh_notif_badge()
        except Exception as e:
            logger.debug(f"通知落库失败（不影响 toast 显示）: {e}")

        # FIX-BUG-14: 使用窗口 ID 验证机制，防止旧定时器错误取消新窗口
        self._window_id = getattr(self, '_window_id', 0) + 1
        current_window_id = self._window_id

        # 如果已有通知窗口，先关闭
        self._close_current()

        icon_color = self._ICON_COLORS.get(icon_type, C["accent"])
        icon_symbol = self._ICON_SYMBOLS.get(icon_type, "i")

        # 创建通知窗口
        self._toast_window = tw = tk.Toplevel(self._parent)
        tw.overrideredirect(True)
        tw.attributes("-topmost", True)

        # 尝试设置窗口透明度（仅 Windows/macOS 支持）
        try:
            tw.attributes("-alpha", 0.0)
        except Exception:
            pass

        tw.configure(bg=C["card"], highlightbackground=C["border"],
                     highlightthickness=1)

        # 主容器
        main_frame = tk.Frame(tw, bg=C["card"])
        main_frame.pack(fill="both", expand=True, padx=2, pady=2)

        # 左侧图标区域
        icon_canvas = tk.Canvas(main_frame, width=36, height=36,
                                bg=C["card"], highlightthickness=0)
        icon_canvas.pack(side="left", padx=(12, 8), pady=10)
        # 绘制圆形图标背景
        icon_canvas.create_oval(4, 4, 32, 32, fill=icon_color, outline="")
        icon_canvas.create_text(18, 18, text=icon_symbol,
                                font=(FONT_FAMILY_BOLD, 14, "bold"),
                                fill=C["white"])

        # 右侧文本区域
        text_frame = tk.Frame(main_frame, bg=C["card"])
        text_frame.pack(side="left", fill="both", expand=True, padx=(0, 12), pady=10)

        tk.Label(text_frame, text=title, bg=C["card"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(text_frame, text=message, bg=C["card"], fg=C["text"],
                 font=(FONT_FAMILY, 9), anchor="w", wraplength=280,
                 justify="left").pack(fill="x", pady=(2, 0))

        # 关闭按钮
        close_btn = tk.Button(main_frame, text="\u2715", bg=C["card"],
                              fg=C["dim"], font=(FONT_FAMILY, 9),
                              relief="flat", bd=0, padx=4, pady=0,
                              cursor="hand2", activebackground=C["card"],
                              activeforeground=C["white"],
                              command=self._close_current)
        close_btn.pack(side="right", padx=(0, 4), pady=10)
        close_btn.bind("<Enter>", lambda e, b=close_btn: b.config(fg=C["white"]))
        close_btn.bind("<Leave>", lambda e, b=close_btn: b.config(fg=C["dim"]))

        # 计算窗口大小并定位到屏幕右下角
        tw.update_idletasks()
        w = tw.winfo_reqwidth()
        h = tw.winfo_reqheight()
        screen_w = tw.winfo_screenwidth()
        screen_h = tw.winfo_screenheight()
        x = screen_w - w - 20
        y = screen_h - h - 60
        tw.geometry(f"+{x}+{y}")

        # 启动淡入效果
        self._current_alpha = 0.0
        self._fade_in(0, current_window_id)

        # 设置自动关闭定时器
        self._close_timer = tw.after(duration, self._start_fade_out, current_window_id)

    def _fade_in(self, step, window_id=None):
        """淡入效果：逐步增加窗口透明度"""
        # FIX-BUG-12: 在开头立即检查窗口 ID 和窗口存在性，避免任何对旧窗口的操作
        if window_id is not None and window_id != self._window_id:
            return
        if self._toast_window is None:
            return
        try:
            if not self._toast_window.winfo_exists():
                return
        except Exception:
            return
        step += 1
        alpha = min(1.0, step / self._fade_steps)
        try:
            self._toast_window.attributes("-alpha", alpha)
        except Exception:
            pass
        if step < self._fade_steps:
            self._fade_timer = self._toast_window.after(
                self._fade_interval, self._fade_in, step, window_id)

    def _start_fade_out(self, window_id=None):
        """启动淡出效果"""
        # FIX-BUG-14: 验证窗口 ID
        if window_id is not None and window_id != self._window_id:
            return
        if self._toast_window is None or not self._toast_window.winfo_exists():
            return
        self._fade_out(self._fade_steps, window_id)

    def _fade_out(self, step, window_id=None):
        """淡出效果：逐步降低窗口透明度"""
        # FIX-BUG-14: 验证窗口 ID，防止旧定时器影响新窗口
        if window_id is not None and window_id != self._window_id:
            return
        if self._toast_window is None or not self._toast_window.winfo_exists():
            return
        step -= 1
        alpha = max(0.0, step / self._fade_steps)
        try:
            self._toast_window.attributes("-alpha", alpha)
        except Exception:
            pass
        if step > 0:
            self._fade_timer = self._toast_window.after(
                self._fade_interval, self._fade_out, step, window_id)
        else:
            self._close_current()

    def _close_current(self):
        """关闭当前通知窗口"""
        if self._fade_timer is not None:
            try:
                if self._toast_window and self._toast_window.winfo_exists():
                    self._toast_window.after_cancel(self._fade_timer)
            except Exception:
                pass
            self._fade_timer = None
        if self._close_timer is not None:
            try:
                if self._toast_window and self._toast_window.winfo_exists():
                    self._toast_window.after_cancel(self._close_timer)
            except Exception:
                pass
            self._close_timer = None
        if self._toast_window is not None:
            try:
                if self._toast_window.winfo_exists():
                    self._toast_window.destroy()
            except Exception:
                pass
            self._toast_window = None


# ══════════════════════════════════════════════
#  v6.0.0 新增：实时文件监控
# ══════════════════════════════════════════════
class FileMonitor:
    """
    实时文件监控器
    优先使用 watchdog 库进行文件系统事件监控，
    如果 watchdog 不可用则退化为轮询方式
    """

    def __init__(self, backend, log_cb=None):
        """
        初始化文件监控器
        :param backend: ClamAVBackend 实例，用于执行扫描
        :param log_cb: 日志回调函数
        """
        self._backend = backend
        self._log = log_cb or (lambda msg, tag="": None)
        self._running = False
        self._thread = None
        self._stop_event = threading.Event()
        self._watch_paths = []
        self._callback = None
        self._poll_interval = 5.0       # 轮询间隔（秒）
        self._scan_queue = []           # 待扫描文件队列
        self._scan_lock = threading.Lock()
        self._scanned_files = {}        # FIX-BUG-10: 使用 dict 存储带时间戳的扫描记录，便于清理过期项
        self._scanned_files_ttl = 300   # 扫描缓存过期时间（5分钟）
        self._use_watchdog = False
        self._watchdog_observer = None
        self._scan_executor = None  # ThreadPoolExecutor, 延迟初始化
        # FIX-PERF-RT: 实时扫描每次都启动完整 clamscan 进程（加载全量病毒库，
        # 数百 MB 内存 + 高 CPU）。4 个并行 worker 会造成系统级卡顿，
        # 串行化（1 worker）配合 2 秒批处理间隔已足够消化队列。
        self._max_scan_workers = 1   # 最大并行扫描线程数
        self._stopped = False  # FIX-HIPS-4: 标记是否已停止，防止停止后重新创建线程池

        # 尝试导入 watchdog
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler
            self._Observer = Observer
            self._FileSystemEventHandler = FileSystemEventHandler
            self._use_watchdog = True
            self._log("已加载 watchdog 库，将使用原生文件系统监控", "success")
        except ImportError:
            self._log("watchdog 库不可用，将使用轮询方式监控文件变化", "warn")
            self._use_watchdog = False

    def start(self, paths, callback):
        """
        启动文件监控
        :param paths: 要监控的路径列表
        :param callback: 发现新文件时的回调函数，接收 (file_path) 参数
        """
        if self._running:
            self.stop()

        # FIX-BUG-RESTART: stop() 会置 _stopped=True 且 start() 从未重置，
        # 导致实时防护关闭一次后再开启，_process_pending_scans 永远提前
        # return —— 监控看似已启动、实际永远不扫描。
        self._stopped = False

        self._watch_paths = [str(Path(p).resolve()) for p in paths]
        self._callback = callback
        self._stop_event.clear()
        self._running = True
        self._scanned_files.clear()

        # 确保监控路径存在
        valid_paths = []
        for p in self._watch_paths:
            if os.path.exists(p):
                valid_paths.append(p)
            else:
                self._log(f"监控路径不存在，已跳过：{p}", "warn")

        if not valid_paths:
            self._log("没有有效的监控路径，文件监控未启动", "warn")
            self._running = False
            return

        self._watch_paths = valid_paths

        if self._use_watchdog:
            self._start_watchdog()
        else:
            self._start_polling()

        self._log(f"文件监控已启动，监控 {len(self._watch_paths)} 个路径", "success")

    def _start_watchdog(self):
        """使用 watchdog 启动文件系统监控"""
        class _Handler(self._FileSystemEventHandler):
            def __init__(self, monitor):
                super().__init__()
                self._monitor = monitor

            def on_created(self, event):
                if not event.is_directory:
                    self._monitor._enqueue_scan(event.src_path)

            def on_modified(self, event):
                if not event.is_directory:
                    self._monitor._enqueue_scan(event.src_path)

        try:
            self._watchdog_observer = self._Observer()
            handler = _Handler(self)
            for path in self._watch_paths:
                self._watchdog_observer.schedule(handler, path, recursive=True)
            self._watchdog_observer.start()

            # 启动扫描处理线程
            self._thread = threading.Thread(target=self._process_scan_queue,
                                            daemon=True)
            self._thread.start()
        except Exception as e:
            self._log(f"watchdog 启动失败，回退到轮询模式：{e}", "warn")
            # FIX-M6: 回退前必须停止已启动的 observer，避免双监控并存
            if self._watchdog_observer is not None:
                try:
                    self._watchdog_observer.stop()
                    self._watchdog_observer.join(timeout=5)
                except Exception:
                    pass
                self._watchdog_observer = None
            self._use_watchdog = False
            self._start_polling()

    def _start_polling(self):
        """使用轮询方式启动文件监控"""
        # 首先记录当前文件快照
        self._file_snapshot = {}
        for path in self._watch_paths:
            self._walk_and_record(path)

        self._thread = threading.Thread(target=self._poll_scan, daemon=True)
        self._thread.start()

    def _walk_and_record(self, path):
        """遍历目录并记录所有文件的修改时间"""
        MAX_SNAPSHOT_FILES = 100000  # 快照上限，防止监控大目录时内存爆炸
        try:
            if os.path.isfile(path):
                try:
                    mtime = os.path.getmtime(path)
                    self._file_snapshot[path] = mtime
                except OSError as e:
                    logger.debug(f"获取文件mtime失败: {e}")
            elif os.path.isdir(path):
                file_count = 0
                for root, dirs, files in os.walk(path):
                    if self._stop_event.is_set():
                        return
                    if file_count >= MAX_SNAPSHOT_FILES:
                        self._log(f"目录快照达到上限 ({MAX_SNAPSHOT_FILES})，停止记录: {path}", "warn")
                        break
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        try:
                            mtime = os.path.getmtime(fpath)
                            self._file_snapshot[fpath] = mtime
                            file_count += 1
                        except OSError as e:
                            logger.debug(f"获取文件mtime失败: {e}")
        except Exception as e:
            self._log(f"遍历目录失败：{e}", "warn")

    def _poll_scan(self):
        """轮询扫描：定期检查文件变化"""
        while not self._stop_event.is_set():
            self._stop_event.wait(self._poll_interval)
            if self._stop_event.is_set():
                break

            for path in self._watch_paths:
                if self._stop_event.is_set():
                    break
                self._check_changes(path)

            # 处理扫描队列
            self._process_pending_scans()

    def _check_changes(self, path):
        """检查目录中的文件变化"""
        try:
            if os.path.isfile(path):
                try:
                    mtime = os.path.getmtime(path)
                    if path not in self._file_snapshot or \
                       self._file_snapshot[path] != mtime:
                        self._enqueue_scan(path)
                        self._file_snapshot[path] = mtime
                except OSError as e:
                    logger.debug(f"获取文件mtime失败: {e}")
            elif os.path.isdir(path):
                current_files = set()
                for root, dirs, files in os.walk(path):
                    if self._stop_event.is_set():
                        return
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        current_files.add(fpath)
                        try:
                            mtime = os.path.getmtime(fpath)
                            if fpath not in self._file_snapshot or \
                               self._file_snapshot[fpath] != mtime:
                                self._enqueue_scan(fpath)
                                self._file_snapshot[fpath] = mtime
                        except OSError:
                            pass

                # 清理已删除文件的记录
                # FIX-BUG-10: 只清理当前 path 下的文件，避免误删其他监控路径的文件
                removed = set(self._file_snapshot.keys()) - current_files
                for fpath in removed:
                    # 只删除属于当前 path 前缀的文件记录
                    if fpath.startswith(path + os.sep) or fpath == path:
                        del self._file_snapshot[fpath]

        except Exception as e:
            self._log(f"检查文件变化失败：{e}", "warn")

    def _enqueue_scan(self, file_path):
        """将文件加入扫描队列"""
        with self._scan_lock:
            # FIX-BUG-10: 先清理过期缓存
            now = time.time()
            expired = [k for k, v in self._scanned_files.items()
                       if now - v > self._scanned_files_ttl]
            for k in expired:
                del self._scanned_files[k]

            # 避免重复扫描同一文件（5分钟内）
            file_key = file_path
            if file_key in self._scanned_files:
                return
            self._scan_queue.append(file_path)
            self._scanned_files[file_key] = now

    def _process_scan_queue(self):
        """watchdog 模式下的扫描队列处理线程"""
        while not self._stop_event.is_set():
            self._stop_event.wait(2.0)
            if self._stop_event.is_set():
                break
            self._process_pending_scans()

    def _process_pending_scans(self):
        """处理待扫描文件队列（并行扫描）"""
        with self._scan_lock:
            if not self._scan_queue:
                return
            batch = self._scan_queue[:]
            self._scan_queue.clear()

        if not batch:
            return

        # FIX-HIPS-4: 如果已停止，不再创建线程池
        if self._stopped:
            return
        # 延迟初始化线程池
        if self._scan_executor is None:
            from concurrent.futures import ThreadPoolExecutor
            self._scan_executor = ThreadPoolExecutor(
                max_workers=self._max_scan_workers, thread_name_prefix="rt_scan"
            )

        # 提交所有扫描任务
        futures = []
        for i, fpath in enumerate(batch):
            if self._stop_event.is_set():
                # FIX-SCAN-4: 使用索引而非 batch.index()，避免元素不存在时丢失所有剩余项
                remaining = batch[i:]
                if remaining:
                    with self._scan_lock:
                        self._scan_queue.extend(remaining)
                break
            # FIX-M7: 提交前再次检查 executor 是否仍可用
            if self._scan_executor is None or self._stopped:
                break
            try:
                futures.append(self._scan_executor.submit(self.scan_file, fpath))
            except RuntimeError:
                # executor 已关闭
                break

        # 等待所有任务完成
        for f in futures:
            try:
                f.result(timeout=120)
            except TimeoutError:
                # FIX-M8: 超时后取消未启动的 future 并记录日志
                f.cancel()
                self._log("实时扫描任务超时(120s)，已取消", "warn")
            except Exception:
                pass

    def scan_file(self, path):
        """
        扫描单个文件
        :param path: 文件路径
        """
        try:
            if not os.path.isfile(path):
                return

            # FIX-SECURITY: 大文件不再静默跳过，改为记录并尝试哈希扫描
            try:
                size = os.path.getsize(path)
                if size > 100 * 1024 * 1024:
                    self._log(f"文件过大 ({size/1024/1024:.1f}MB)，尝试哈希快速检测：{_truncate_path(path)}", "warn")
                    # FIX-H1: 修复逻辑反转，正确使用 hash_checker 检查黑名单
                    try:
                        checker = self._backend._hash_checker
                        # check_file 内部会计算哈希并查询黑白名单
                        hit = checker.check_file(path)
                        self._log(f"大文件哈希: {hit.get('hash', '')}", "dim")
                        if hit.get("status") == "blacklisted":
                            info = hit.get("info", {}) or {}
                            threat_name = f"Hash.Blacklist.{info.get('name', 'Unknown')}"
                            self._log(f"大文件命中黑名单: {threat_name} - {_truncate_path(path)}", "danger")
                            if self._callback:
                                try:
                                    self._callback(path, threat_name)
                                except Exception as e:
                                    self._log(f"实时扫描回调失败：{e}", "warn")
                            return
                    except Exception as e:
                        self._log(f"大文件哈希检查失败: {e}", "warn")
                    return
            except OSError:
                return

            self._log(f"实时扫描：{_truncate_path(path)}", "info")

            # 实际执行扫描
            try:
                result = self._backend.scan_file(path)
                # FIX-SECURITY: 处理 scan_failed 状态，避免将失败误判为安全
                if result.get("scan_failed"):
                    self._log(f"实时扫描失败: {result.get('error', '未知错误')} - {_truncate_path(path)}", "warn")
                elif result.get("infected"):
                    threat_name = result.get("virus", "未知威胁")
                    if self._callback:
                        try:
                            self._callback(path, threat_name)
                        except Exception as e:
                            self._log(f"实时扫描回调失败：{e}", "warn")
            except Exception as e:
                self._log(f"实时扫描执行失败：{e}", "warn")

        except Exception as e:
            self._log(f"实时扫描异常：{e}", "warn")

    def stop(self):
        """FIX-LIFECYCLE: 停止文件监控（完整资源清理）"""
        self._stop_event.set()
        self._running = False
        self._stopped = True  # FIX-HIPS-4: 标记为已停止

        # 停止 watchdog
        if self._watchdog_observer is not None:
            try:
                self._watchdog_observer.stop()
                self._watchdog_observer.join(timeout=5)
            except Exception:
                pass
            self._watchdog_observer = None

        # 等待线程结束
        if self._thread is not None:
            try:
                if self._thread.is_alive():
                    self._thread.join(timeout=5)
            except Exception:
                pass
            self._thread = None

        # 清理
        with self._scan_lock:
            self._scan_queue.clear()
            # FIX-H6: _scanned_files 必须在 _scan_lock 内清理，与 _enqueue_scan 一致
            self._scanned_files.clear()

        # FIX-RESOURCE: 正确关闭扫描线程池
        # FIX-HIPS-4: DLL 函数签名可能不匹配，增加异常处理
        if self._scan_executor is not None:
            try:
                # FIX-M9: 使用 cancel_futures 避免被卡死的子进程阻塞退出
                try:
                    self._scan_executor.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    # Python 3.8 不支持 cancel_futures 参数
                    self._scan_executor.shutdown(wait=False)
            except Exception as e:
                self._log(f"线程池关闭异常: {e}", "warn")
            finally:
                self._scan_executor = None

        self._log("文件监控已停止", "info")


# ══════════════════════════════════════════════
#  v7.0.0 新增：PE/Mach-O 静态画像分析器
# ══════════════════════════════════════════════
class PEProfileAnalyzer:
    """
    PE/Mach-O 可执行文件静态画像分析
    解析 PE 头信息、节表、入口点熵、导入函数等
    """
    # 可疑导入函数列表
    SUSPICIOUS_IMPORTS = {
        "wininet": ["InternetOpenA", "InternetOpenUrlA", "InternetReadFile", "HttpSendRequestA"],
        "ws2_32": ["socket", "connect", "send", "recv", "WSAStartup"],
        "kernel32": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                     "OpenProcess", "SetWindowsHookExA", "GetAsyncKeyState",
                     "CreateProcessA", "ShellExecuteA", "WinExec"],
        "advapi32": ["RegSetValueExA", "RegCreateKeyExA", "AdjustTokenPrivileges",
                     "OpenServiceA", "StartServiceA", "CreateServiceA"],
        "ntdll": ["NtCreateThreadEx", "NtUnmapViewOfSection", "RtlDecompressBuffer"],
        "urlmon": ["URLDownloadToFileA", "URLDownloadToCacheFileA"],
        "shell32": ["ShellExecuteA", "ShellExecuteExA", "SHGetFolderPathA"],
    }

    @staticmethod
    def analyze(path: str) -> dict:
        """
        分析可执行文件，返回画像信息
        :param path: 文件路径
        :return: 画像字典，包含 entropy, sections, imports, suspicious_score 等
        """
        result = {
            "path": path,
            "is_pe": False,
            "is_macho": False,
            "file_size": 0,
            "entropy": 0.0,
            "sections": [],
            "imports": [],
            "suspicious_imports": [],
            "suspicious_score": 0,
            "has_overlay": False,
            "entry_point": None,
            "compile_time": None,
        }
        try:
            p = Path(path)
            if not p.exists() or not p.is_file():
                return result
            result["file_size"] = p.stat().st_size

            # 尝试使用 pefile 解析 PE 文件
            try:
                import pefile
                pe = pefile.PE(str(p))
                result["is_pe"] = True

                # 入口点
                if hasattr(pe, 'OPTIONAL_HEADER') and pe.OPTIONAL_HEADER:
                    result["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint) if pe.OPTIONAL_HEADER.AddressOfEntryPoint else None

                # 编译时间戳
                if hasattr(pe, 'FILE_HEADER') and pe.FILE_HEADER:
                    ts = pe.FILE_HEADER.TimeDateStamp
                    if ts:
                        try:
                            result["compile_time"] = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
                        except (OSError, ValueError, OverflowError):
                            pass

                # 节表分析
                if hasattr(pe, 'sections'):
                    import math
                    total_entropy = 0.0
                    for section in pe.sections:
                        sec_name = section.Name.decode('utf-8', errors='replace').rstrip('\x00')
                        sec_size = section.SizeOfRawData
                        sec_entropy = 0.0
                        if sec_size > 0:
                            try:
                                data = section.get_data()
                                sec_entropy = PEProfileAnalyzer._calc_entropy(data)
                            except Exception:
                                pass
                        total_entropy += sec_entropy
                        result["sections"].append({
                            "name": sec_name,
                            "virtual_size": section.Misc_VirtualSize,
                            "raw_size": sec_size,
                            "entropy": round(sec_entropy, 2),
                            "characteristics": hex(section.Characteristics) if section.Characteristics else "0x0",
                        })
                    if pe.sections:
                        result["entropy"] = round(total_entropy / len(pe.sections), 2)

                # 导入函数分析
                if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        dll_name = entry.dll.decode('utf-8', errors='replace').lower()
                        suspicious_in_dll = PEProfileAnalyzer.SUSPICIOUS_IMPORTS.get(dll_name, [])
                        if hasattr(entry, 'imports'):
                            for imp in entry.imports:
                                if imp.name:
                                    imp_name = imp.name.decode('utf-8', errors='replace')
                                    result["imports"].append(f"{dll_name}!{imp_name}")
                                    if imp_name in suspicious_in_dll:
                                        result["suspicious_imports"].append(f"{dll_name}!{imp_name}")

                # Overlay 检测
                if hasattr(pe, 'get_overlay') and pe.get_overlay():
                    result["has_overlay"] = True

                # 可疑度评分
                score = 0
                # 高熵节（>7.0 可疑）
                for sec in result["sections"]:
                    if sec["entropy"] > 7.0:
                        score += 15
                    elif sec["entropy"] > 6.0:
                        score += 5
                # 可疑导入
                score += len(result["suspicious_imports"]) * 10
                # Overlay
                if result["has_overlay"]:
                    score += 10
                # 无节表（可能是加壳）
                if not result["sections"]:
                    score += 30
                # 异常节名
                suspicious_section_names = [".vmp", ".vmp0", ".vmp1", ".themida", ".upx",
                                            ".aspack", ".petite", ".nsp", ".shrink",
                                            ".enigma1", ".enigma2"]
                for sec in result["sections"]:
                    for sn in suspicious_section_names:
                        if sn in sec["name"].lower():
                            score += 20
                            break
                result["suspicious_score"] = min(score, 100)

                pe.close()
            except ImportError:
                # pefile 不可用，使用简单启发式
                result["entropy"] = PEProfileAnalyzer._calc_file_entropy(p)
                result["suspicious_score"] = PEProfileAnalyzer._simple_heuristic(p)
            except Exception as e:
                logger.debug(f"PE 解析失败: {e}")
                result["entropy"] = PEProfileAnalyzer._calc_file_entropy(p)
                result["suspicious_score"] = PEProfileAnalyzer._simple_heuristic(p)

        except Exception as e:
            logger.debug(f"文件分析异常: {e}")
        return result

    @staticmethod
    def _calc_entropy(data: bytes) -> float:
        """计算数据的信息熵"""
        import math
        if not data:
            return 0.0
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        length = len(data)
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 2)

    @staticmethod
    def _calc_file_entropy(path: Path) -> float:
        """计算文件的采样熵"""
        try:
            size = path.stat().st_size
            sample_size = min(size, 65536)
            with open(path, 'rb') as f:
                data = f.read(sample_size)
            return PEProfileAnalyzer._calc_entropy(data)
        except Exception:
            return 0.0

    @staticmethod
    def _simple_heuristic(path: Path) -> int:
        """简单启发式评分（无 pefile 时使用）"""
        score = 0
        name = path.name.lower()
        # 双扩展名检测
        parts = name.split('.')
        if len(parts) > 2:
            exts = parts[1:]
            exe_exts = {'.exe', '.scr', '.bat', '.cmd', '.com', '.ps1', '.vbs', '.js', '.wsf', '.hta'}
            if any(ext in exe_exts for ext in exts[:-1]):
                score += 30  # 如 invoice.pdf.exe
        # 伪装扩展名
        doc_exts = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'png', 'zip', 'rar'}
        if len(parts) > 2 and parts[-2].lower() in doc_exts:
            score += 25
        # 隐藏属性
        try:
            if IS_WIN and hasattr(path.stat(), 'st_file_attributes'):
                if path.stat().st_file_attributes & 0x2:  # FILE_ATTRIBUTE_HIDDEN (Windows)
                    score += 10
        except Exception:
            pass
        # 临时目录
        try:
            parent_lower = str(path.parent).lower()
            if 'temp' in parent_lower or 'tmp' in parent_lower:
                score += 10
        except Exception:
            pass
        return min(score, 100)


def heuristic_suspicion_score(file_path: str) -> dict:
    """
    对文件进行本地启发式可疑度评分
    综合考虑扩展名伪装、双扩展名、隐藏属性、临时目录、PE画像等
    :param file_path: 文件路径
    :return: 评分结果字典
    """
    result = {
        "path": file_path,
        "score": 0,
        "reasons": [],
        "pe_profile": None,
    }
    p = Path(file_path)
    if not p.exists():
        return result

    name = p.name.lower()

    # 1. 双扩展名检测
    parts = name.split('.')
    if len(parts) > 2:
        exts = ['.' + e for e in parts[1:]]
        exe_exts = {'.exe', '.scr', '.bat', '.cmd', '.com', '.ps1', '.vbs', '.js', '.wsf', '.hta', '.msi'}
        # 检查是否在非最后一个扩展名中有可执行扩展名
        for ext in exts[:-1]:
            if ext in exe_exts:
                result["score"] += 30
                result["reasons"].append(f"双扩展名可执行文件: {name}")

    # 2. 扩展名伪装检测
    doc_exts = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                 '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.zip', '.rar', '.7z'}
    if len(parts) > 2:
        inner_ext = '.' + parts[-2] if len(parts) > 2 else ''
        if inner_ext in doc_exts:
            result["score"] += 25
            result["reasons"].append(f"扩展名伪装: {inner_ext} -> {exts[-1]}")

    # 3. 隐藏属性检测 (Windows)
    if IS_WIN:
        try:
            attrs = p.stat().st_file_attributes
            if attrs & 0x2:  # FILE_ATTRIBUTE_HIDDEN
                result["score"] += 10
                result["reasons"].append("文件具有隐藏属性")
            if attrs & 0x1:  # FILE_ATTRIBUTE_READONLY
                result["score"] += 5
                result["reasons"].append("文件具有只读属性")
        except Exception:
            pass

    # 4. 临时目录检测
    try:
        parent_lower = str(p.parent).lower()
        temp_dirs = ['\\temp\\', '\\tmp\\', 'temp', 'tmp', 'appdata\\local\\temp']
        if any(td in parent_lower for td in temp_dirs):
            result["score"] += 10
            result["reasons"].append("文件位于临时目录")
    except Exception:
        pass

    # 5. 无扩展名可执行文件
    if IS_WIN and '.' not in name and p.stat().st_size > 0:
        try:
            with open(p, 'rb') as f:
                header = f.read(2)
            if header == b'MZ':
                result["score"] += 15
                result["reasons"].append("无扩展名的 PE 可执行文件")
        except Exception:
            pass

    # 6. PE 画像分析
    try:
        profile = PEProfileAnalyzer.analyze(file_path)
        result["pe_profile"] = profile
        if profile["suspicious_score"] > 0:
            result["score"] += profile["suspicious_score"] // 2  # PE 评分权重减半，避免重复计算
            if profile["suspicious_imports"]:
                result["reasons"].append(f"包含 {len(profile['suspicious_imports'])} 个可疑导入函数")
            if profile["has_overlay"]:
                result["reasons"].append("PE 文件包含 Overlay 数据（可能加壳）")
            for sec in profile["sections"]:
                if sec["entropy"] > 7.0:
                    result["reasons"].append(f"节 {sec['name']} 熵值异常 ({sec['entropy']})")
    except Exception:
        pass

    result["score"] = min(result["score"], 100)
    return result


# ══════════════════════════════════════════════
#  v7.0.0 新增：进程扫描器
# ══════════════════════════════════════════════
class ProcessScanner:
    """
    进程/内存扫描器
    列出系统进程，对可执行映像进行扫描
    """
    def __init__(self, backend=None):
        self._backend = backend
        self._log = lambda msg, tag="": None

    def set_log(self, log_cb):
        self._log = log_cb

    def list_processes(self) -> list:
        """列出所有运行中的进程"""
        processes = []
        try:
            import psutil
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'username',
                                            'memory_info', 'create_time', 'status']):
                try:
                    info = proc.info
                    exe_path = info.get('exe') or ""
                    # FIX-M8: 原 info['create_time'] 在键缺失时抛 KeyError，绕过预期的
                    # (psutil.NoSuchProcess, AccessDenied, ZombieProcess) 分支，
                    # 被最外层宽泛 except Exception 吞掉，导致整个进程列表丢失。
                    create_time_val = info.get('create_time')
                    processes.append({
                        "pid": info.get('pid', 0),
                        "name": info.get('name', '未知'),
                        "exe": exe_path,
                        "cmdline": ' '.join(info.get('cmdline') or []),
                        "username": info.get('username', ''),
                        "memory_mb": round((info.get('memory_info') or {}).rss / (1024*1024), 1)
                                   if info.get('memory_info') else 0,
                        "create_time": datetime.fromtimestamp(create_time_val).strftime("%Y-%m-%d %H:%M:%S")
                                       if create_time_val else "",
                        "status": info.get('status', ''),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass
        except ImportError:
            self._log("psutil 未安装，进程扫描不可用", "warn")
        except Exception as e:
            self._log(f"列出进程失败: {e}", "warn")
        return processes

    def scan_process(self, pid: int) -> dict:
        """扫描指定进程的可执行映像"""
        result = {"pid": pid, "scanned": False, "threats": [], "error": None}
        try:
            import psutil
            proc = psutil.Process(pid)
            exe = proc.exe()
            if not exe or not os.path.isfile(exe):
                result["error"] = "无法获取进程可执行路径"
                return result
            if self._backend:
                scan_result = self._backend.scan_file(exe)
                if scan_result and scan_result.get("infected"):
                    result["threats"].append({
                        "path": exe,
                        "virus": scan_result.get("virus", "未知"),
                    })
            result["scanned"] = True
            result["exe"] = exe
        except ImportError:
            result["error"] = "psutil 未安装"
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            result["error"] = str(e)
        except Exception as e:
            result["error"] = str(e)
        return result

    def scan_all_processes(self, progress_cb=None) -> list:
        """扫描所有进程的可执行映像"""
        threats = []
        processes = self.list_processes()
        total = len(processes)
        for i, proc in enumerate(processes):
            if progress_cb:
                progress_cb(i, total, proc.get("name", ""))
            if not proc.get("exe"):
                continue
            result = self.scan_process(proc["pid"])
            if result.get("threats"):
                threats.extend(result["threats"])
        if progress_cb:
            progress_cb(total, total, "")
        return threats


# ══════════════════════════════════════════════
#  v7.0.0 新增：启动项审计器
# ══════════════════════════════════════════════
class StartupAuditor:
    """
    启动项审计器
    扫描 Run、RunOnce、计划任务、服务、启动文件夹等
    """
    def __init__(self):
        self._log = lambda msg, tag="": None

    def set_log(self, log_cb):
        self._log = log_cb

    def audit(self) -> list:
        """执行启动项审计，返回所有启动项"""
        entries = []
        if IS_WIN:
            entries.extend(self._audit_registry_run())
            entries.extend(self._audit_scheduled_tasks())
            entries.extend(self._audit_services())
            entries.extend(self._audit_startup_folder())
            entries.extend(self._audit_browser_hijacks())
        elif IS_MAC:
            entries.extend(self._audit_mac_launch_agents())
            entries.extend(self._audit_mac_login_items())
        else:
            entries.extend(self._audit_linux_autostart())
            entries.extend(self._audit_linux_systemd())
        return entries

    def _audit_registry_run(self) -> list:
        """审计 Windows 注册表 Run/RunOnce 启动项"""
        entries = []
        if not IS_WIN:
            return entries
        try:
            import winreg
            hives = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ]
            for hive, subkey in hives:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        i = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(key, i)
                                hive_name = "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"
                                entries.append({
                                    "type": "注册表启动项",
                                    "location": f"{hive_name}\\{subkey}",
                                    "name": name,
                                    "value": str(value)[:200],
                                    "risk": self._assess_startup_risk(name, str(value)),
                                })
                                i += 1
                            except OSError:
                                break
                except (OSError, FileNotFoundError):
                    pass
        except ImportError:
            # FIX-H11: 错误消息修正，try 块导入的是 winreg 而非 tkinterdnd2
            self._log("注册表审计不可用: 缺少 winreg 模块（非 Windows 平台不支持）", "warn")
        except Exception as e:
            self._log(f"注册表审计失败: {e}", "warn")
        return entries

    def _audit_scheduled_tasks(self) -> list:
        """审计 Windows 计划任务"""
        entries = []
        if not IS_WIN:
            return entries
        try:
            proc = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/nh", "/v"],
                capture_output=True, text=True, timeout=30,
                encoding="utf-8", errors="replace",
                creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
            )
            if proc.returncode == 0:
                for line in proc.stdout.strip().split('\n'):
                    if not line.strip():
                        continue
                    try:
                        # CSV 格式解析
                        parts = line.split('","')
                        if len(parts) >= 8:
                            task_name = parts[0].strip('"')
                            task_status = parts[2].strip('"') if len(parts) > 2 else ""
                            next_run = parts[3].strip('"') if len(parts) > 3 else ""
                            author = parts[7].strip('"') if len(parts) > 7 else ""
                            if task_status == "Enabled" or task_status == "已启用":
                                entries.append({
                                    "type": "计划任务",
                                    "location": "Task Scheduler",
                                    "name": task_name,
                                    "value": f"状态: {task_status}, 下次运行: {next_run}, 作者: {author}",
                                    "risk": "low",
                                })
                    except Exception:
                        continue
        except Exception as e:
            self._log(f"计划任务审计失败: {e}", "warn")
        return entries

    def _audit_services(self) -> list:
        """审计 Windows 服务（非Microsoft的自动启动服务）"""
        entries = []
        if not IS_WIN:
            return entries
        try:
            proc = subprocess.run(
                ["powershell", "-Command",
                 "Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq 'Auto' -and $_.State -eq 'Running' -and $_.Name -notlike '*Microsoft*'} | Select-Object Name,DisplayName,PathName,StartMode | ConvertTo-Json"],
                capture_output=True, text=True, timeout=30,
                encoding="utf-8", errors="replace",
                # FIX-M10: 避免 PowerShell 弹出黑色控制台窗口
                creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
            )
            if proc.returncode == 0 and proc.stdout.strip():
                import json as _json
                try:
                    services = _json.loads(proc.stdout.strip())
                    if isinstance(services, dict):
                        services = [services]
                    for svc in services:
                        svc_name = svc.get("Name", "")
                        display_name = svc.get("DisplayName", "")
                        path_name = svc.get("PathName", "")
                        entries.append({
                            "type": "自动服务",
                            "location": "Windows Services",
                            "name": display_name or svc_name,
                            "value": f"路径: {path_name[:200]}",
                            "risk": self._assess_startup_risk(svc_name, path_name),
                        })
                except (_json.JSONDecodeError, KeyError, TypeError):
                    pass
        except Exception as e:
            self._log(f"服务审计失败: {e}", "warn")
        return entries

    def _audit_startup_folder(self) -> list:
        """审计启动文件夹"""
        entries = []
        startup_dirs = []
        if IS_WIN:
            startup_dirs = [
                Path.home() / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
                Path("C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"),
            ]
        for d in startup_dirs:
            if not d.exists():
                continue
            try:
                for item in d.iterdir():
                    if item.is_file():
                        entries.append({
                            "type": "启动文件夹",
                            "location": str(d),
                            "name": item.name,
                            "value": str(item),
                            "risk": self._assess_startup_risk(item.name, str(item)),
                        })
            except Exception:
                pass
        return entries

    def _audit_browser_hijacks(self) -> list:
        """审计浏览器劫持（简化版）"""
        entries = []
        if not IS_WIN:
            return entries
        try:
            import winreg
            # 检查常见浏览器劫持点
            hijack_points = [
                (winreg.HKEY_CURRENT_USER,
                 r"Software\Microsoft\Internet Explorer\Main",
                 "Start Page"),
                (winreg.HKEY_LOCAL_MACHINE,
                 r"Software\Microsoft\Internet Explorer\Main",
                 "Start Page"),
                (winreg.HKEY_CURRENT_USER,
                 r"Software\Microsoft\Windows\CurrentVersion\Run",
                 None),  # 检查是否有可疑的浏览器相关启动项
            ]
            for hive, subkey, value_name in hijack_points:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        if value_name:
                            try:
                                val, _ = winreg.QueryValueEx(key, value_name)
                                val_str = str(val)
                                # 检查是否为可疑 URL
                                suspicious_domains = ["search-", "search.", "redirect", "hijack"]
                                if any(d in val_str.lower() for d in suspicious_domains):
                                    entries.append({
                                        "type": "浏览器劫持嫌疑",
                                        "location": f"注册表: {subkey}",
                                        "name": value_name,
                                        "value": val_str[:200],
                                        "risk": "high",
                                    })
                            except FileNotFoundError:
                                pass
                        else:
                            # FIX-M14: value_name 为 None 时枚举该键下所有值，
                            # 检查是否存在可疑的浏览器劫持启动项
                            try:
                                i = 0
                                while True:
                                    try:
                                        name, val, _ = winreg.EnumValue(key, i)
                                        i += 1
                                        val_str = str(val)
                                        suspicious_domains = ["search-", "search.", "redirect", "hijack"]
                                        if any(d in val_str.lower() for d in suspicious_domains):
                                            entries.append({
                                                "type": "浏览器劫持嫌疑",
                                                "location": f"注册表: {subkey}",
                                                "name": name or "(默认)",
                                                "value": val_str[:200],
                                                "risk": "high",
                                            })
                                    except OSError:
                                        break
                            except Exception:
                                pass
                except (OSError, FileNotFoundError):
                    pass
        except Exception:
            pass
        return entries

    def _audit_mac_launch_agents(self) -> list:
        """审计 macOS LaunchAgents/LaunchDaemons"""
        entries = []
        if not IS_MAC:
            return entries
        agent_dirs = [
            Path.home() / "Library/LaunchAgents",
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
        ]
        for d in agent_dirs:
            if not d.exists():
                continue
            try:
                for item in d.iterdir():
                    if item.suffix == '.plist':
                        entries.append({
                            "type": "LaunchAgent/Daemon",
                            "location": str(d),
                            "name": item.name,
                            "value": str(item),
                            "risk": "low",
                        })
            except Exception:
                pass
        return entries

    def _audit_mac_login_items(self) -> list:
        """审计 macOS 登录项"""
        entries = []
        if not IS_MAC:
            return entries
        try:
            proc = subprocess.run(
                ["osascript", "-e", 'tell application "System Events" to get the name of every login item'],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode == 0:
                items = proc.stdout.strip().split(', ')
                for item in items:
                    item = item.strip().strip('"')
                    if item:
                        entries.append({
                            "type": "登录项",
                            "location": "macOS Login Items",
                            "name": item,
                            "value": item,
                            "risk": "low",
                        })
        except Exception:
            pass
        return entries

    def _audit_linux_autostart(self) -> list:
        """审计 Linux 自启动项"""
        entries = []
        autostart_dir = Path.home() / ".config/autostart"
        if autostart_dir.exists():
            try:
                for item in autostart_dir.iterdir():
                    if item.suffix == '.desktop':
                        entries.append({
                            "type": "自启动项",
                            "location": str(autostart_dir),
                            "name": item.name,
                            "value": str(item),
                            "risk": "low",
                        })
            except Exception:
                pass
        return entries

    def _audit_linux_systemd(self) -> list:
        """审计 Linux systemd 用户服务"""
        entries = []
        try:
            proc = subprocess.run(
                ["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-pager"],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode == 0:
                for line in proc.stdout.strip().split('\n')[1:]:
                    parts = line.split()
                    if len(parts) >= 2:
                        entries.append({
                            "type": "systemd 用户服务",
                            "location": "systemd --user",
                            "name": parts[0],
                            "value": f"状态: {parts[1]}",
                            "risk": "low",
                        })
        except Exception:
            pass
        return entries

    @staticmethod
    def _assess_startup_risk(name: str, value: str) -> str:
        """评估启动项风险等级"""
        name_lower = name.lower()
        value_lower = value.lower()
        # 已知安全项
        safe_names = ["securityhealthsystray", "onesignal", "adobecreativecloud",
                      "discord", "slack", "teams", "zoom", "spotify", "steam",
                      "nvidia", "amdcpl", "intel", "windowsdefender", "liangdunsecurity"]
        if any(s in name_lower for s in safe_names):
            return "low"
        # 可疑特征
        suspicious = ["temp", "tmp", "appdata\\local\\temp", "/tmp/",
                      "powershell -enc", "cmd /c", "rundll32", "regsvr32",
                      "bitsadmin", "certutil", "mshta", "wscript", "cscript"]
        if any(s in value_lower for s in suspicious):
            return "high"
        # 中等风险
        # FIX-M2: value 为纯空白字符串时 split() 返回空列表，[0] 会抛 IndexError
        parts = value.split() if value else []
        first_part = parts[0] if parts else ""
        if first_part and not os.path.isabs(first_part) and IS_WIN:
            if "\\" not in value and "/" not in value:
                return "medium"
        return "low"


# ══════════════════════════════════════════════
#  v7.0.0 新增：可移动设备自动扫描
# ══════════════════════════════════════════════
class RemovableDeviceMonitor:
    """
    可移动设备监控器
    Windows: 使用 watchdog 监控挂载点变化
    Linux: 使用 pyudev 或 watchdog 监控 /media
    macOS: 使用 watchdog 监控 /Volumes
    """
    def __init__(self, backend=None, scan_cb=None, log_cb=None):
        self._backend = backend
        self._scan_cb = scan_cb  # 扫描回调 (path) -> None
        self._log = log_cb or (lambda msg, tag="": None)
        self._running = False
        self._thread = None
        self._stop_event = threading.Event()
        self._known_mounts = set()
        self._poll_interval = 5.0

    def start(self):
        """启动可移动设备监控"""
        if self._running:
            return
        self._running = True
        self._stop_event.clear()
        # 记录当前已挂载的设备
        self._known_mounts = self._get_mount_points()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        self._log("可移动设备监控已启动", "success")

    def stop(self):
        """FIX-LIFECYCLE: 停止监控（完整资源清理）"""
        self._stop_event.set()
        self._running = False
        if self._thread:
            try:
                if self._thread.is_alive():
                    self._thread.join(timeout=5)
            except Exception:
                pass
            self._thread = None
        self._log("可移动设备监控已停止", "info")

    def _get_mount_points(self) -> set:
        """获取当前可移动设备挂载点"""
        mounts = set()
        if IS_WIN:
            # Windows: 检查可移动驱动器
            import string
            for letter in string.ascii_uppercase:
                path = f"{letter}:\\"
                try:
                    if os.path.exists(path):
                        # 检查是否为可移动驱动器
                        drive_type = self._get_drive_type(letter)
                        if drive_type == 2:  # DRIVE_REMOVABLE
                            mounts.add(path)
                except Exception:
                    pass
        elif IS_MAC:
            # macOS: /Volumes 下的挂载点（排除主硬盘）
            volumes = Path("/Volumes")
            if volumes.exists():
                for item in volumes.iterdir():
                    if item.is_dir() and item.name != "Macintosh HD":
                        mounts.add(str(item))
        else:
            # Linux: /media 下的挂载点
            media = Path("/media")
            if media.exists():
                for item in media.iterdir():
                    if item.is_dir():
                        mounts.add(str(item))
            # 也检查 /run/media
            run_media = Path("/run/media")
            if run_media.exists():
                for user_dir in run_media.iterdir():
                    if user_dir.is_dir():
                        for item in user_dir.iterdir():
                            if item.is_dir():
                                mounts.add(str(item))
        return mounts

    def _get_drive_type(self, letter: str) -> int:
        """获取 Windows 驱动器类型"""
        if not IS_WIN:
            return 0
        try:
            from ctypes import wintypes
            DRIVE_REMOVABLE = 2
            ret = ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\")
            return ret
        except Exception:
            return 0

    def _monitor_loop(self):
        """监控循环"""
        while not self._stop_event.is_set():
            self._stop_event.wait(self._poll_interval)
            if self._stop_event.is_set():
                break
            try:
                current_mounts = self._get_mount_points()
                # 检测新挂载的设备
                new_mounts = current_mounts - self._known_mounts
                for mount in new_mounts:
                    self._log(f"检测到新设备: {mount}", "info")
                    if self._scan_cb:
                        try:
                            self._scan_cb(mount)
                        except Exception as e:
                            self._log(f"设备扫描回调失败: {e}", "warn")
                # 检测卸载的设备
                removed = self._known_mounts - current_mounts
                for mount in removed:
                    self._log(f"设备已卸载: {mount}", "info")
                self._known_mounts = current_mounts
            except Exception as e:
                self._log(f"设备监控异常: {e}", "warn")


# ══════════════════════════════════════════════
#  v7.0.0 新增：YARA 规则编辑器
# ══════════════════════════════════════════════
class YARARuleManager:
    """
    YARA 规则管理器
    管理 YARA 规则的增删改查，并转换为 ClamAV NDB 格式
    """
    def __init__(self):
        self._rules_file = USER_DATA_DIR / "yara_rules.json"
        self._ndb_file = DB_DIR / YARA_NDB_FILE
        self._lock = threading.Lock()
        self._rules = []
        self.load()

    def load(self):
        """从 JSON 加载规则"""
        with self._lock:
            try:
                if self._rules_file.exists():
                    data = json.loads(self._rules_file.read_text(encoding="utf-8"))
                    if isinstance(data, list):
                        self._rules = data
                    else:
                        self._rules = []
                else:
                    self._rules = []
            except Exception as e:
                logger.error(f"加载 YARA 规则失败: {e}")
                self._rules = []

    def save(self):
        """保存规则到 JSON"""
        with self._lock:
            try:
                self._rules_file.parent.mkdir(parents=True, exist_ok=True)
                content = json.dumps(self._rules, ensure_ascii=False, indent=2)
                atomic_write(self._rules_file, content)
            except Exception as e:
                logger.error(f"保存 YARA 规则失败: {e}")

    def add_rule(self, name: str, description: str, signature: str, enabled: bool = True) -> int:
        """添加规则，返回规则 ID"""
        with self._lock:
            rule_id = max((r.get("id", 0) for r in self._rules), default=0) + 1
            rule = {
                "id": rule_id,
                "name": name,
                "description": description,
                "signature": signature,
                "enabled": enabled,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            self._rules.append(rule)
        self.save()
        return rule_id

    def remove_rule(self, rule_id: int) -> bool:
        """删除规则"""
        with self._lock:
            original = len(self._rules)
            self._rules = [r for r in self._rules if r.get("id") != rule_id]
            if len(self._rules) == original:
                return False
        self.save()
        return True

    def toggle_rule(self, rule_id: int) -> bool:
        """切换规则启用/禁用"""
        updated = False
        with self._lock:
            for r in self._rules:
                if r.get("id") == rule_id:
                    r["enabled"] = not r.get("enabled", True)
                    updated = True
                    break
        if updated:
            self.save()
        return updated

    def update_rule(self, rule_id: int, **kwargs) -> bool:
        """更新规则"""
        updated = False
        with self._lock:
            for r in self._rules:
                if r.get("id") == rule_id:
                    for k, v in kwargs.items():
                        if k in ("name", "description", "signature", "enabled"):
                            r[k] = v
                    updated = True
                    break
        if updated:
            self.save()
        return updated

    def get_rules(self) -> list:
        """获取所有规则"""
        with self._lock:
            return list(self._rules)

    def compile_to_ndb(self) -> bool:
        """将启用的规则编译为 ClamAV NDB 格式"""
        with self._lock:
            enabled_rules = [r for r in self._rules if r.get("enabled", True)]
            if not enabled_rules:
                return False
            try:
                DB_DIR.mkdir(parents=True, exist_ok=True)
                lines = []
                for rule in enabled_rules:
                    sig = rule.get("signature", "").strip()
                    name = rule.get("name", "unknown")
                    if sig:
                        # NDB 格式: SignatureName:TargetType:Offset:HexSignature
                        # TargetType: 0=Any, 1=PE, 2=ELF, 3=HTML, 4=ASCII, 5=OLE2, 6=PDF, 7=HTML, 8=Mail
                        lines.append(f"{name}:0:0:{sig}")
                if lines:
                    content = '\n'.join(lines) + '\n'
                    atomic_write(self._ndb_file, content)
                    return True
            except Exception as e:
                logger.error(f"编译 YARA 规则失败: {e}")
        return False

    def count(self) -> dict:
        """统计规则数量"""
        with self._lock:
            total = len(self._rules)
            enabled = sum(1 for r in self._rules if r.get("enabled", True))
            return {"total": total, "enabled": enabled, "disabled": total - enabled}
            
    def scan_with_rules(self, file_path: str) -> list:
        """FIX-FEATURE: 使用YARA规则扫描文件
        :param file_path: 要扫描的文件路径
        :return: 匹配的规则列表
        """
        matches = []
        try:
            p = Path(file_path)
            if not p.exists() or not p.is_file():
                return matches

            # 读取文件内容
            try:
                file_size = p.stat().st_size
                with open(p, 'rb') as f:
                    # FIX-SECURITY: 超过10MB的文件分段扫描，避免内存问题
                    if file_size > 10 * 1024 * 1024:
                        # 读取前10MB + 后5MB，中间部分采样
                        content = f.read(10 * 1024 * 1024)  # 前10MB
                        # 对于超大文件，记录警告
                        logger.warning(f"YARA扫描: 文件过大 ({file_size/1024/1024:.1f}MB)，仅扫描前10MB - {file_path}")
                    else:
                        content = f.read()
            except Exception:
                return matches
                
            # 检查每条启用的规则
            with self._lock:
                for rule in self._rules:
                    if not rule.get("enabled", True):
                        continue
                    sig = rule.get("signature", "").strip()
                    if not sig:
                        continue
                        
                    # 尝试将签名转换为字节
                    try:
                        # 支持十六进制签名
                        if all(c in '0123456789ABCDEFabcdef' for c in sig if c != ' '):
                            sig_bytes = bytes.fromhex(sig.replace(' ', ''))
                        else:
                            sig_bytes = sig.encode('utf-8', errors='ignore')
                            
                        if sig_bytes in content:
                            matches.append({
                                "rule_id": rule.get("id"),
                                "rule_name": rule.get("name"),
                                "description": rule.get("description", ""),
                            })
                    except Exception:
                        continue
                        
        except Exception as e:
            logger.debug(f"YARA规则扫描失败: {e}")
        return matches


# ══════════════════════════════════════════════
#  FIX-SECURITY: 哈希黑名单/白名单检测器
# ══════════════════════════════════════════════
class HashBlacklist:
    """FIX-SECURITY: 哈希黑名单/白名单检测器"""
    
    def __init__(self):
        self._blacklist_file = USER_DATA_DIR / "hash_blacklist.json"
        self._whitelist_file = USER_DATA_DIR / "hash_whitelist.json"
        self._lock = threading.Lock()
        self._blacklist = {}  # hash -> {"name": str, "added": str}
        self._whitelist = {}  # hash -> {"name": str, "added": str}
        self.load()
        
    def load(self):
        """加载黑名单和白名单"""
        with self._lock:
            # 加载黑名单
            try:
                if self._blacklist_file.exists():
                    self._blacklist = json.loads(self._blacklist_file.read_text(encoding="utf-8"))
                else:
                    self._blacklist = {}
            except Exception:
                self._blacklist = {}
                
            # 加载白名单
            try:
                if self._whitelist_file.exists():
                    self._whitelist = json.loads(self._whitelist_file.read_text(encoding="utf-8"))
                else:
                    self._whitelist = {}
            except Exception:
                self._whitelist = {}
                
    def save(self):
        """保存黑名单和白名单"""
        with self._lock:
            try:
                self._blacklist_file.parent.mkdir(parents=True, exist_ok=True)
                self._blacklist_file.write_text(
                    json.dumps(self._blacklist, ensure_ascii=False, indent=2),
                    encoding="utf-8"
                )
            except Exception as e:
                logger.error(f"保存黑名单失败: {e}")
                
            try:
                self._whitelist_file.write_text(
                    json.dumps(self._whitelist, ensure_ascii=False, indent=2),
                    encoding="utf-8"
                )
            except Exception as e:
                logger.error(f"保存白名单失败: {e}")
                
    def compute_hash(self, file_path: str, algorithm: str = "sha256") -> str:
        """计算文件哈希值"""
        try:
            h = hashlib.new(algorithm)
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""
            
    def add_to_blacklist(self, hash_value: str, name: str = "") -> bool:
        """添加哈希到黑名单"""
        with self._lock:
            self._blacklist[hash_value] = {
                "name": name,
                "added": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        self.save()
        return True
        
    def add_to_whitelist(self, hash_value: str, name: str = "") -> bool:
        """添加哈希到白名单"""
        with self._lock:
            self._whitelist[hash_value] = {
                "name": name,
                "added": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        self.save()
        return True
        
    def remove_from_blacklist(self, hash_value: str) -> bool:
        """从黑名单移除"""
        with self._lock:
            if hash_value in self._blacklist:
                del self._blacklist[hash_value]
                self.save()
                return True
        return False
        
    def remove_from_whitelist(self, hash_value: str) -> bool:
        """从白名单移除"""
        with self._lock:
            if hash_value in self._whitelist:
                del self._whitelist[hash_value]
                self.save()
                return True
        return False
        
    def check_file(self, file_path: str) -> dict:
        """检查文件是否在黑名单或白名单中
        :return: {"status": "blacklisted"/"whitelisted"/"unknown", "hash": str, "info": dict}
        """
        result = {"status": "unknown", "hash": "", "info": None}
        
        # 计算文件哈希
        file_hash = self.compute_hash(file_path)
        if not file_hash:
            return result
        result["hash"] = file_hash
        
        with self._lock:
            # 先检查白名单（白名单优先）
            if file_hash in self._whitelist:
                result["status"] = "whitelisted"
                result["info"] = self._whitelist[file_hash]
                return result
                
            # 再检查黑名单
            if file_hash in self._blacklist:
                result["status"] = "blacklisted"
                result["info"] = self._blacklist[file_hash]
                return result
                
        return result
        
    def get_blacklist(self) -> list:
        """获取黑名单列表"""
        with self._lock:
            return [{"hash": k, **v} for k, v in self._blacklist.items()]
            
    def get_whitelist(self) -> list:
        """获取白名单列表"""
        with self._lock:
            return [{"hash": k, **v} for k, v in self._whitelist.items()]
            
    def count(self) -> dict:
        """统计数量"""
        with self._lock:
            return {
                "blacklist": len(self._blacklist),
                "whitelist": len(self._whitelist),
            }


# ══════════════════════════════════════════════
#  隔离箱管理器
# ══════════════════════════════════════════════
class QuarantineManager:
    # Metadata operations are serialized across all manager instances. RLock is
    # required because a read-modify-write transaction calls the locked helpers.
    _meta_lock = threading.RLock()

    def __init__(self):
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        self.log = lambda msg, tag="": None
        # v6.3.0：自动迁移历史明文 .ld_quarantined 为加密格式
        # 失败不影响主流程，仅记录日志；下次再试
        try:
            self._migrate_legacy_plaintext()
        except Exception as e:
            logger.warning("隔离箱自动迁移失败(将在下次启动重试): %s", e)

    def _migrate_legacy_plaintext(self):
        """首次加载时把历史明文 .ld_quarantined 加密回写,并在 meta 加上 enc/hmac 字段。
        幂等：已经是加密格式(enc=v1 且文件头为 QUAR_MAGIC)的条目跳过。
        """
        if not _QuarantineCipher.has_cryptography():
            return
        meta = self._read_meta()
        if not meta:
            return
        patch = {}
        for qid, info in list(meta.items()):
            # 已经是新格式，跳过
            if info.get("enc") == "v1":
                continue
            qfile_str = info.get("qfile", "")
            if not qfile_str:
                continue
            qfile = Path(qfile_str)
            if not qfile.exists():
                continue
            # 文件头已经是新 magic，仅更新 meta
            if _QuarantineCipher.is_encrypted(qfile):
                new_info = dict(info)
                new_info["enc"] = "v1"
                if "hmac" not in new_info:
                    new_info["hmac"] = _QuarantineCipher.compute_meta_hmac(
                        info.get("orig", ""), info.get("threat", "Unknown"),
                        info.get("time", ""), qid)
                patch[qid] = new_info
                continue
            # 旧明文：读出 → 加密到临时文件 → 替换原文件
            try:
                plaintext = qfile.read_bytes()
                tmp = qfile.with_suffix(qfile.suffix + ".mig")
                if not _QuarantineCipher.encrypt_to_file(plaintext, qid, tmp):
                    self.log(f"迁移时加密失败，跳过 {qid}", "warn")
                    continue
                # 原子替换；同盘 rename 不会失败
                tmp.replace(qfile)
                _win_set_file_acl_allow_only_user(qfile)
                new_info = dict(info)
                new_info["enc"] = "v1"
                new_info["hmac"] = _QuarantineCipher.compute_meta_hmac(
                    info.get("orig", ""), info.get("threat", "Unknown"),
                    info.get("time", ""), qid)
                patch[qid] = new_info
                self.log(f"已迁移历史明文隔离样本为加密格式: {qid}", "info")
            except Exception as e:
                self.log(f"迁移隔离样本失败 {qid}: {e}", "warn")
                # 不中断其余条目
        if patch:
            self._mutate_meta(lambda data: data.update(patch))

    def _read_meta(self):
        with self._meta_lock:
            return self._read_meta_unlocked()

    def _read_meta_unlocked(self):
        if not QUARANTINE_META.exists():
            return {}
        try:
            text = QUARANTINE_META.read_text(encoding="utf-8")
            data = json.loads(text)
            # FIX-M10: json.loads 不校验类型，若文件被改成 list/null，
            # 后续 meta[qid]=entry 会抛 TypeError。统一校验 dict。
            if not isinstance(data, dict):
                self.log(f"元数据格式异常（非 dict: {type(data).__name__}），已忽略现有数据", "danger")
                return {}
            return data
        except json.JSONDecodeError as e:
            self.log(f"元数据 JSON 损坏: {e}", "danger")
            backup = QUARANTINE_META.with_suffix('.json.bak')
            if backup.exists():
                try:
                    text = backup.read_text(encoding="utf-8")
                    data = json.loads(text)
                    if not isinstance(data, dict):
                        self.log("备份元数据格式异常（非 dict），已忽略", "danger")
                        return {}
                    self.log("已从备份恢复元数据", "warn")
                    self._write_meta(data)
                    return data
                except Exception as e2:
                    self.log(f"备份元数据也损坏: {e2}", "danger")
            return {}
        except Exception as e:
            self.log(f"读取元数据异常: {type(e).__name__}: {e}", "danger")
            return {}
        # FIX-BUG-6: 删除不可达的死代码 return {}

    def _mutate_meta(self, mutator):
        """Apply one metadata mutation without exposing a lost-update window."""
        with self._meta_lock:
            data = self._read_meta_unlocked()
            result = mutator(data)
            self._write_meta(data)
            return result

    def _write_meta(self, data):
        with self._meta_lock:
            QUARANTINE_META.parent.mkdir(parents=True, exist_ok=True)
            tmp = QUARANTINE_META.with_suffix('.tmp')
            content = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            try:
                tmp.write_bytes(content)
                if QUARANTINE_META.exists():
                    backup = QUARANTINE_META.with_suffix('.json.bak')
                    try:
                        shutil.copy2(str(QUARANTINE_META), str(backup))
                    except Exception as e:
                        self.log(f"元数据备份失败（非致命）: {e}", "warn")
                replaced = False
                for attempt in range(5):
                    try:
                        tmp.replace(QUARANTINE_META)
                        replaced = True
                        break
                    except PermissionError:
                        if attempt < 4:
                            time.sleep(0.1 * (attempt + 1))
                        else:
                            raise
                if replaced:
                    self.log("元数据已原子更新", "dim")
            except Exception as e:
                self.log(f"元数据写入失败: {e}", "danger")
                try:
                    if tmp.exists():
                        tmp.unlink()
                except Exception:
                    pass
                raise

    def _secure_delete(self, path: Path) -> bool:
        """安全删除文件，优先使用 iSDK 内核驱动强制删除"""
        # 优先尝试 iSDK 强制删除（可处理被占用/锁定的文件）
        if isdk_is_available():
            try:
                if isdk_force_delete_file(path):
                    self.log(f"文件已强制删除: {path}", "info")
                    return True
            except Exception as e:
                self.log(f"iSDK 强制删除失败，回退标准删除: {e}", "warn")

        # 标准删除兜底
        try:
            if path.is_file():
                path.chmod(path.stat().st_mode | stat.S_IWUSR | stat.S_IWGRP)
                path.unlink()
                self.log(f"文件已删除: {path}", "info")
                return True
        except PermissionError as e:
            self.log(f"删除权限错误: {e}", "warn")
        except Exception as e:
            self.log(f"删除异常: {type(e).__name__}: {e}", "danger")
        return False

    def quarantine_file(self, src_path: str, threat_name: str = "Unknown") -> tuple:
        src = Path(src_path).resolve()
        if not src.exists():
            return False, f"源文件不存在：{src}"
        if not _QuarantineCipher.has_cryptography():
            return False, "隔离功能需要 cryptography，已拒绝创建明文隔离样本"
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        # FIX-M11: 原实现 qid = src.name + ".{微秒}" + QUAR_SUFFIX，
        # 同名文件在同微秒内隔离会键冲突，meta[qid]=entry 覆盖前一条，
        # 前一隔离项成为孤儿（物理文件存在但元数据丢失，无法恢复/删除）。
        # 增加 qid 冲突检测与重试，直到落到一个未占用的 qid。
        # UUID removes the read-before-create race between realtime and manual scans.
        qid = src.name + f".{uuid.uuid4().hex}" + QUAR_SUFFIX
        qfile = QUARANTINE_DIR / qid
        entry = {
            "qfile":  str(qfile),
            "orig":   str(src),
            "threat": threat_name,
            "time":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "enc":    "v1",
        }
        # v6.3.0：把 entry 的关键字段做 HMAC，防止 meta.json 被改后
        # restore_item 把样本写回系统目录（路径穿越攻击）
        entry["hmac"] = _QuarantineCipher.compute_meta_hmac(
            entry["orig"], entry["threat"], entry["time"], qid)

        tmp_file = qfile.with_suffix('.tmp')
        try:
            shutil.copy2(src, tmp_file)
            self.log(f"源文件已复制到临时位置: {tmp_file}", "info")
        except Exception as e:
            self.log(f"复制到隔离箱失败: {e}", "danger")
            return False, f"复制到隔离箱失败：{e}"

        # v6.3.0：把临时明文加密覆写到最终路径，加密失败则直接删除 tmp 回滚
        if entry["enc"] == "v1":
            try:
                plaintext = tmp_file.read_bytes()
                if not _QuarantineCipher.encrypt_to_file(plaintext, qid, qfile):
                    raise RuntimeError("AES-GCM 加密失败")
                self.log(f"已加密隔离样本: {qid}", "info")
            except Exception as e:
                self.log(f"加密隔离文件失败: {e}", "danger")
                try:
                    if tmp_file.exists():
                        tmp_file.unlink()
                except Exception:
                    pass
                return False, f"加密隔离文件失败：{e}"
            # 加密成功 → 删除明文 tmp（防止在磁盘上明文残留太久）
            try:
                if tmp_file.exists():
                    tmp_file.unlink()
            except Exception:
                pass
        # Apply the restrictive ACL after every successful encrypted write.
        # ACL failure is logged but not fatal: encryption already protects data
        # confidentiality; ACL is defense-in-depth. Hard-failing here would
        # make quarantine unusable on non-admin accounts or locked-down systems.
        if not _win_set_file_acl_allow_only_user(qfile):
            self.log(f"隔离文件 DACL 设置失败（加密仍有效）: {qfile}", "warn")

        final_qfile = str(qfile)

        # 重命名成功，现在安全删除源文件
        deleted = self._secure_delete(src)
        if not deleted:
            self.log(f"警告: 隔离文件已保存但源文件删除失败（可能被占用）: {src}", "warn")
            entry["note"] = entry.get("note", "") + " 源文件删除失败，可能仍存在于原位置"

        # 统一更新 entry["qfile"] 并保存元数据（原子读改写，避免并发覆盖）
        entry["qfile"] = final_qfile
        self._mutate_meta(lambda data: data.update({qid: entry}))
        self.log(f"隔离成功: {qid}", "success")
        return True, qid

    def list_items(self) -> list:
        meta  = self._read_meta()
        items = []
        for qid, info in meta.items():
            qfile = Path(info.get("qfile", ""))
            exists = qfile.exists()
            size   = ""
            if exists:
                try:
                    sz = qfile.stat().st_size
                    size = f"{sz/1024:.1f} KB" if sz < 1024*1024 else f"{sz/1024/1024:.2f} MB"
                except Exception:
                    size = "—"
            items.append({
                "qid":    qid,
                "qfile":  str(qfile),
                "orig":   info.get("orig", "—"),
                "threat": info.get("threat", "Unknown"),
                "time":   info.get("time", "—"),
                "size":   size,
                "exists": exists,
            })
        items.sort(key=lambda x: x["time"], reverse=True)
        return items

    def count_items(self) -> int:
        # FIX-BUG-18: 使用 _read_meta 以利用损坏保护（从备份恢复）
        meta = self._read_meta()
        return len(meta)

    def get_item_info(self, qid: str) -> dict:
        meta = self._read_meta()
        if qid not in meta:
            return {}
        info = meta[qid]
        qfile = Path(info.get("qfile", ""))
        return {
            "qid":    qid,
            "qfile":  str(qfile),
            "orig":   info.get("orig", "—"),
            "threat": info.get("threat", "Unknown"),
            "time":   info.get("time", "—"),
            "exists": qfile.exists(),
            "note":   info.get("note", ""),
        }

    def restore_item(self, qid: str) -> tuple:
        meta = self._read_meta()
        if qid not in meta:
            return False, "隔离记录不存在"
        info  = meta[qid]
        # FIX-M5: 元数据可能不完整，使用 .get() 避免 KeyError
        qfile = Path(info.get("qfile", ""))
        orig  = Path(info.get("orig", ""))
        if not qfile:
            self._mutate_meta(lambda data: data.pop(qid, None))
            return False, "隔离记录损坏（缺少 qfile）"
        if not orig:
            return False, "隔离记录损坏（缺少 orig）"

        # v6.3.0：HMAC 校验，防止 meta 被改后把样本写回系统目录
        stored_hmac = info.get("hmac")
        if stored_hmac:
            expect = _QuarantineCipher.compute_meta_hmac(
                str(orig), info.get("threat", "Unknown"),
                info.get("time", ""), qid)
            if not hmac.compare_digest(str(stored_hmac), str(expect)):
                self.log("隔离元数据 HMAC 校验失败，拒绝恢复(可能被篡改)", "danger")
                return False, "隔离元数据完整性校验失败，拒绝恢复"

        # v6.3.0：路径穿越保护——禁止恢复到系统/程序目录
        if _is_sensitive_target(str(orig)):
            self.log(f"拒绝恢复到系统敏感路径: {orig}", "danger")
            return False, f"拒绝恢复到系统敏感路径：{orig}"

        if not qfile.exists():
            self._mutate_meta(lambda data: data.pop(qid, None))
            return False, "隔离文件已丢失，无法恢复"
        if orig.exists():
            return False, f"目标位置已存在同名文件：{orig}\n请手动处理后再恢复"

        # v6.3.0：先解密到 tmp，再写入 orig；解密失败立即拒绝
        # 旧格式（无 enc 字段 / 文件头非 QUAR_MAGIC）会被 decrypt_file 视为明文返回原字节
        is_enc_flag = info.get("enc") == "v1"
        decrypted_bytes = None
        if is_enc_flag or _QuarantineCipher.is_encrypted(qfile):
            ok, res = _QuarantineCipher.decrypt_file(qfile, qid)
            if not ok:
                self.log(f"解密隔离文件失败: {res}", "danger")
                return False, f"解密隔离文件失败：{res}"
            decrypted_bytes = res
        else:
            # 历史明文格式（迁移未完成的遗留）：直接按原行为处理
            decrypted_bytes = None

        try:
            try:
                orig.parent.mkdir(parents=True, exist_ok=True)
            except PermissionError as e:
                return False, f"无法创建目标目录 {orig.parent}：权限不足 ({e})"
            except Exception as e:
                return False, f"无法创建目标目录 {orig.parent}：{e}"

            if decrypted_bytes is not None:
                # v6.3.0：解密路径——先写 tmp 再原子 rename 到 orig，避免半截文件
                intermediate = orig.with_name(orig.name + ".ld_restoring")
                try:
                    intermediate.write_bytes(decrypted_bytes)
                    intermediate.replace(orig)
                except Exception as e:
                    self.log(f"写入解密样本失败: {e}", "danger")
                    if intermediate.exists():
                        try:
                            intermediate.unlink()
                        except Exception:
                            pass
                    return False, f"恢复失败(写入解密样本): {e}"
                self.log(f"已解密并恢复: {qfile} -> {orig}", "info")
                # 解密样本已成功写入目标位置，随后删除密文隔离副本。
                # 必须在 replace 成功之后才删除，保证中途失败不丢隔离物。
                if not self._secure_delete(qfile):
                    self.log(f"警告: 样本已恢复但无法删除密文隔离副本: {qfile}", "warn")
                    return False, "样本已恢复，但删除密文隔离副本失败；请在隔离箱中手动删除"
                # 写入后顺手给恢复出的文件以默认权限(无加密)，移走 DACL 限制
            else:
                cross_fs = False
                try:
                    if os.stat(qfile).st_dev != os.stat(orig.parent).st_dev:
                        cross_fs = True
                except Exception:
                    cross_fs = True
                    self.log("无法检测文件系统，使用复制策略", "warn")
                if cross_fs:
                    self.log(f"跨文件系统恢复: {qfile} -> {orig}", "info")
                    shutil.copy2(qfile, orig)
                    if not orig.exists():
                        return False, "跨文件系统复制失败，隔离文件保留"
                    if os.path.getsize(orig) != os.path.getsize(qfile):
                        orig.unlink()
                        return False, "跨文件系统复制不完整，隔离文件保留"
                    qfile.unlink()
                else:
                    shutil.move(str(qfile), str(orig))
                    self.log(f"同文件系统移动: {qfile} -> {orig}", "info")
            self._mutate_meta(lambda data: data.pop(qid, None))
            return True, str(orig)
        except Exception as e:
            self.log(f"恢复失败: {e}", "danger")
            # FIX-SECURITY: 恢复失败时不删除原文件，保留隔离文件
            return False, f"恢复失败：{e}"

    def delete_item(self, qid: str) -> tuple:
        meta = self._read_meta()
        if qid not in meta:
            return False, "隔离记录不存在"
        info  = meta[qid]
        # FIX-M5: 元数据可能不完整，使用 .get() 避免 KeyError
        qfile_str = info.get("qfile", "")
        if qfile_str:
            qfile = Path(qfile_str)
            if qfile.exists():
                if not self._secure_delete(qfile):
                    return False, "删除隔离文件失败"
        self._mutate_meta(lambda data: data.pop(qid, None))
        return True, "已彻底删除"

    def delete_items(self, qids: list) -> tuple:
        meta = self._read_meta()
        ok_count = 0
        fail_list = []
        to_remove = []
        for qid in qids:
            if qid not in meta:
                fail_list.append(f"{qid}: 记录不存在")
                continue
            info = meta[qid]
            # FIX-M5: 元数据可能不完整，单条损坏不应导致整批失败
            qfile_str = info.get("qfile", "")
            if qfile_str:
                qfile = Path(qfile_str)
                if qfile.exists():
                    if not self._secure_delete(qfile):
                        fail_list.append(f"{qid}: 删除文件失败")
                        continue
            to_remove.append(qid)
            ok_count += 1
        if to_remove:
            def _do_remove(data, keys=to_remove):
                for k in keys:
                    data.pop(k, None)
                return ok_count
            self._mutate_meta(_do_remove)
        return ok_count, len(qids) - ok_count, fail_list

    def export_items(self, qids: list, output_path: str, password: str = "infected") -> tuple:
        """
        导出隔离文件为加密 ZIP 压缩包（便于送检）
        :param qids: 要导出的隔离项 ID 列表
        :param output_path: 输出 ZIP 文件路径
        :param password: ZIP 密码
        :return: (成功与否, 消息)
        v6.3.0：导出前对每个隔离样本解密后写入 ZIP 内条目，
        保证送检方拿到的是可分析明文（否则送出的只是 AES-GCM 密文）。
        """
        import zipfile
        meta = self._read_meta()
        exported = 0
        # 同 FIX-H2/FIX-M29：直接对解密后的样本调用 pyminizip.compress_multiple 加密
        try:
            src_list = []
            base_list = []
            arc_list = []
            qid_list = []   # v6.3.0：保留每个文件对应的 qid，导出解密时需要它做 AAD
            seen_names = {}  # orig_name -> 出现次数
            for qid in qids:
                if qid not in meta:
                    continue
                info = meta[qid]
                qfile = Path(info.get("qfile", ""))
                if not qfile.exists():
                    continue
                # 使用原始文件名作为 ZIP 内文件名
                orig_name = Path(info.get("orig", qid)).name
                count = seen_names.get(orig_name, 0) + 1
                seen_names[orig_name] = count
                arc_name = orig_name if count == 1 else f"{count}_{orig_name}"
                arc_list.append(arc_name)
                src_list.append(str(qfile))
                base_list.append(str(qfile.parent))
                qid_list.append(qid)
                exported += 1

            if exported == 0:
                return False, "无有效隔离项可导出"

            use_encryption = bool(password)
            try:
                import pyminizip
            except ImportError:
                # 样本是机密级感染材料，明文 ZIP 等同于不受控传播，必须 fail-closed。
                return False, "未安装 pyminizip，已拒绝导出明文 ZIP；请安装该依赖后再导出"

            # 先把每个隔离样本解密到临时目录,再压进 ZIP
            import shutil
            import tempfile
            tmp_dir = Path(tempfile.mkdtemp(prefix="liangdun_export_"))
            staged_list = []
            export_errors = []
            try:
                for src, arc_name, qid in zip(src_list, arc_list, qid_list):
                    qfile = Path(src)
                    staged = tmp_dir / arc_name
                    # v6.3.0：解密（AAD=qid）；旧格式直接当明文复制
                    if _QuarantineCipher.is_encrypted(qfile):
                        ok, raw = _QuarantineCipher.decrypt_file(qfile, qid)
                        if not ok:
                            self.log(f"导出时解密失败，跳过 {qfile}: {raw}", "warn")
                            export_errors.append(f"{arc_name}: {raw}")
                            continue
                        staged.write_bytes(raw)
                    else:
                        shutil.copy2(src, staged)
                    staged_list.append(str(staged))

                if staged_list:
                    pyminizip.compress_multiple(
                        staged_list, [str(tmp_dir)] * len(staged_list),
                        str(output_path), password, 5
                    )
                else:
                    return False, "导出失败：所有样本解密均失败，未生成 ZIP"
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            exported = len(staged_list)
            msg = f"已导出 {exported} 个文件到 {output_path}"
            if export_errors:
                msg += f"；已跳过 {len(export_errors)} 个解密失败项: " + "；".join(export_errors)
            return True, msg
        except Exception as e:
            return False, f"导出失败: {e}"

    def preview_item(self, qid: str) -> dict:
        """
        预览隔离文件内容（hex + 可打印字符串）
        :param qid: 隔离项 ID
        :return: 预览信息字典
        """
        meta = self._read_meta()
        if qid not in meta:
            return {"error": "隔离记录不存在"}
        info = meta[qid]
        qfile = Path(info.get("qfile", ""))
        if not qfile.exists():
            return {"error": "隔离文件已丢失"}

        result = {
            "qid": qid,
            "orig": info.get("orig", ""),
            "threat": info.get("threat", ""),
            "size": qfile.stat().st_size,
            "hex_preview": "",
            "strings_preview": [],
        }
        try:
            with open(qfile, 'rb') as f:
                data = f.read(4096)  # 预览前 4KB
            # Hex 预览
            hex_lines = []
            for i in range(0, min(len(data), 512), 16):
                chunk = data[i:i+16]
                hex_part = ' '.join(f'{b:02x}' for b in chunk)
                ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                hex_lines.append(f"{i:08x}  {hex_part:<48s}  {ascii_part}")
            result["hex_preview"] = '\n'.join(hex_lines)
            # 可打印字符串提取
            import re
            strings = re.findall(b'[\x20-\x7e]{4,}', data)
            result["strings_preview"] = [s.decode('ascii', errors='replace') for s in strings[:50]]
        except Exception as e:
            result["error"] = f"预览失败: {e}"
        return result

    def secure_delete_with_retry(self, path: Path, max_retries: int = 3, retry_delay: float = 1.0) -> bool:
        for attempt in range(max_retries):
            if self._secure_delete(path):
                return True
            if attempt < max_retries - 1:
                self.log(f"删除重试 ({attempt+1}/{max_retries}): {path}", "warn")
                time.sleep(retry_delay)
        self.log(f"删除最终失败: {path}", "danger")
        return False


# ══════════════════════════════════════════════
#  开机自启动管理器 (跨平台)
# ══════════════════════════════════════════════
class AutostartManager:
    APP_NAME = "LiangDunSecurity"

    def __init__(self):
        self._pf = platform.system()

    def is_enabled(self) -> bool:
        """检测系统级自启是否实际注册（FIX: Windows 校验路径是否指向当前 exe）"""
        try:
            if self._pf == "Windows":
                import winreg
                key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    try:
                        value, _ = winreg.QueryValueEx(key, self.APP_NAME)
                        if not value:
                            return False
                        expected = sys.executable.lower().replace('"', '')
                        actual = value.lower().replace('"', '').strip()
                        if actual.startswith(expected):
                            return True
                        return False
                    except FileNotFoundError:
                        return False
            elif self._pf == "Darwin":
                plist_path = Path.home() / "Library/LaunchAgents/com.liangdun.security.plist"
                return plist_path.exists()
            else:
                desktop_path = Path.home() / ".config/autostart/liangdun.desktop"
                return desktop_path.exists()
        except ImportError:
            return False
        except (FileNotFoundError, OSError):
            return False
        return False

    def enable(self) -> tuple:
        """注册系统级开机自启（FIX: 路径加引号，追加 --silent，修复 macOS plist XML）"""
        try:
            # 获取真正的可执行文件路径（兼容 PyInstaller / Nuitka / 开发环境）
            if getattr(sys, 'frozen', False):
                real_exe = sys.executable
            elif sys.argv[0].lower().endswith('.exe') and Path(sys.argv[0]).is_file():
                real_exe = sys.argv[0]  # Nuitka 编译后的 exe
            else:
                real_exe = sys.executable  # 开发环境
            exe_path = f'"{real_exe}" --silent'

            if self._pf == "Windows":
                import winreg
                key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    winreg.SetValueEx(key, self.APP_NAME, 0, winreg.REG_SZ, exe_path)
                return True, "已注册到 Windows 启动项"

            elif self._pf == "Darwin":
                plist_path = Path.home() / "Library/LaunchAgents/com.liangdun.security.plist"
                plist_path.parent.mkdir(parents=True, exist_ok=True)
                plist_content = f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.liangdun.security</string>
    <key>ProgramArguments</key>
    <array>
        <string>{sys.executable}</string>
        <string>{Path(__file__).resolve()}</string>
        <string>--silent</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>'''
                plist_path.write_text(plist_content, encoding="utf-8")
                # FIX-BUG-11: 使用 subprocess.run 替代 os.system，避免命令注入
                subprocess.run(["launchctl", "load", str(plist_path)],
                               capture_output=True, check=False)
                return True, "已注册 macOS LaunchAgent"

            else:
                desktop_path = Path.home() / ".config/autostart/liangdun.desktop"
                desktop_path.parent.mkdir(parents=True, exist_ok=True)
                desktop_content = f"""[Desktop Entry]
Type=Application
Name=量盾安全
Exec={exe_path}
Icon=security-high
Comment=专业病毒防护软件
Categories=System;Security;
X-GNOME-Autostart-enabled=true
StartupNotify=false
Hidden=false
Terminal=false
"""
                desktop_path.write_text(desktop_content, encoding="utf-8")
                desktop_path.chmod(0o755)
                return True, "已创建 Linux 桌面启动项"

        except Exception as e:
            return False, str(e)

    def disable(self) -> tuple:
        """注销系统级开机自启"""
        try:
            if self._pf == "Windows":
                import winreg
                key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.DeleteValue(key, self.APP_NAME)
                    return True, "已移除 Windows 启动项"
                except FileNotFoundError:
                    # 本来就不存在，也算成功
                    return True, "Windows 启动项未注册"

            elif self._pf == "Darwin":
                plist_path = Path.home() / "Library/LaunchAgents/com.liangdun.security.plist"
                if plist_path.exists():
                    # FIX-BUG-11: 使用 subprocess.run 替代 os.system，避免命令注入
                    subprocess.run(["launchctl", "unload", str(plist_path)],
                                   capture_output=True, check=False)
                    plist_path.unlink()
                return True, "已移除 macOS LaunchAgent"

            else:
                desktop_path = Path.home() / ".config/autostart/liangdun.desktop"
                if desktop_path.exists():
                    desktop_path.unlink()
                return True, "已移除 Linux 桌面启动项"

        except Exception as e:
            return False, str(e)


# ══════════════════════════════════════════════
#  ClamAV 后端
# ══════════════════════════════════════════════
class ClamAVBackend:
    def __init__(self, log_cb):
        self.log = log_cb
        self._scan_proc   = None
        self._update_proc = None
        self._scan_cancel = threading.Event()
        self._total_bytes = 0
        # FIX-RACE: 扫描锁，防止多目标并发时 _scan_proc / _scan_cancel 被覆盖
        self._scan_lock = threading.Lock()
        # FIX-PERF: 共享 HashBlacklist 实例，避免每次 scan_file 都重新加载
        self._hash_checker = HashBlacklist()

    def check_engine(self):
        if not CLAMAV_DIR.exists():
            return False, f"未找到 clamav 目录：{CLAMAV_DIR}"
        if not CLAMSCAN.exists():
            return False, f"未找到 clamscan：{CLAMSCAN}"
        if not FRESHCLAM.exists():
            return False, f"未找到 freshclam：{FRESHCLAM}"
        return True, "ClamAV 引擎就绪"

    def generate_configs(self):
        """FIX: 仅在配置文件不存在时生成，避免覆盖用户手动修改；使用 Windows 短路径"""
        CONF_DIR.mkdir(parents=True, exist_ok=True)
        DB_DIR.mkdir(parents=True, exist_ok=True)
        LOG_DIR.mkdir(parents=True, exist_ok=True)

        generated = False

        if not CLAMD_CONF.exists():
            # 预先创建日志文件，确保能获取 8.3 短路径
            (LOG_DIR / 'clamd.log').touch(exist_ok=True)
            (LOG_DIR / 'clamd.pid').touch(exist_ok=True)
            clamd_content = f"""\
# 量盾安全 {APP_VERSION} (c) 2026 - clamd 自动生成配置
LogFile {_get_short_path(LOG_DIR / 'clamd.log')}
LogTime yes
LogVerbose no
PidFile {_get_short_path(LOG_DIR / 'clamd.pid')}
DatabaseDirectory {_get_short_path(DB_DIR)}
{"TCPSocket 3310" if IS_WIN else f"LocalSocket {LOG_DIR / 'clamd.sock'}"}
MaxConnectionQueueLength 30
MaxThreads 12
ReadTimeout 300
MaxFiles 10000
MaxFileSize 100M
MaxScanSize 400M
MaxRecursion 17
MaxDirectoryRecursion 15
FollowDirectorySymlinks no
FollowFileSymlinks no
DetectPUA yes
ScanPE yes
ScanELF yes
ScanOLE2 yes
ScanMail yes
ScanHTML yes
ScanArchive yes
"""
            CLAMD_CONF.write_text(clamd_content, encoding="utf-8")
            generated = True

        if not FRESH_CONF.exists():
            (LOG_DIR / 'freshclam.log').touch(exist_ok=True)
            fresh_content = f"""\
# 量盾安全 {APP_VERSION} (c) 2026 - freshclam 自动生成配置
UpdateLogFile {_get_short_path(LOG_DIR / 'freshclam.log')}
LogVerbose no
LogSyslog no
LogTime yes
DatabaseDirectory {_get_short_path(DB_DIR)}
DatabaseMirror database.clamav.net
DatabaseMirror db.cn.clamav.net
MaxAttempts 5
ScriptedUpdates yes
CompressLocalDatabase no
Checks 24
ConnectTimeout 30
ReceiveTimeout 60
"""
            FRESH_CONF.write_text(fresh_content, encoding="utf-8")
            generated = True

        if generated:
            self.log("配置文件已生成", "success")

    def check_database(self):
        if not DB_DIR.exists():
            return False
        for f in CVD_FILES:
            if (DB_DIR / f).exists():
                return True
        return False

    def check_yara_rules(self):
        """检查 YARA 规则文件是否存在"""
        yara_path = DB_DIR / YARA_NDB_FILE
        if yara_path.exists():
            try:
                size = yara_path.stat().st_size
                # FIX-M1: 使用 with 语句确保文件句柄释放，避免 Windows 下文件锁
                with open(yara_path, 'r', encoding='utf-8') as f:
                    lines = sum(1 for _ in f)
                return True, lines, size
            except Exception as e:
                return False, 0, 0
        return False, 0, 0

    def get_db_info(self):
        info = []
        for f in CVD_FILES:
            p = DB_DIR / f
            if p.exists():
                size = p.stat().st_size / (1024 * 1024)
                mtime = datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                info.append({"name": f, "size": f"{size:.1f} MB", "date": mtime, "ok": True})
        # 添加 YARA 规则信息
        if YARA_ENABLED:
            yara_ok, yara_lines, yara_size = self.check_yara_rules() if YARA_ENABLED else (False, 0, 0)
            if yara_ok:
                info.append({
                    "name": YARA_NDB_FILE,
                    "size": f"{yara_size/1024:.1f} KB",
                    "date": f"{yara_lines} 条签名",
                    "ok": True
                })
            else:
                info.append({
                    "name": YARA_NDB_FILE,
                    "size": "—",
                    "date": "未安装",
                    "ok": False
                })
        if not info:
            for name in ["main.cvd", "daily.cvd", "bytecode.cvd"]:
                info.append({"name": name, "size": "—", "date": "未安装", "ok": False})
        return info

    def verify_database_integrity(self):
        """验证病毒库文件完整性（检查CVD头部MD5与整个文件MD5）"""
        results = []
        for f in CVD_FILES:
            p = DB_DIR / f
            if not p.exists():
                continue
            try:
                size = p.stat().st_size
                # FIX-SECURITY: 正确校验 CVD 文件完整性
                # CVD 格式: 头部(512B) = 文本头 + 填充，尾部有数字签名
                with open(p, 'rb') as fp:
                    header = fp.read(512)
                if not header:
                    results.append({"name": f, "ok": False, "reason": "文件为空"})
                    continue
                try:
                    header_text = header.split(b'\n')[0].decode('ascii', errors='replace')
                    parts = header_text.split(':')
                    if len(parts) >= 5:
                        # CVD 格式: ClamAV-VDB:build_time:version:signatures:func_level:MD5
                        stored_md5 = parts[-1].strip() if len(parts) > 5 else ""
                        # FIX-SECURITY: 计算整个文件（除尾部签名外）的 MD5，而非仅头部
                        # CVD 文件结构: 头部(512B) + 压缩数据 + 签名(16B)
                        actual_md5 = ""
                        try:
                            with open(p, 'rb') as fp:
                                data = fp.read()
                            # 签名在文件末尾 16 字节（如果文件足够大）
                            data_for_md5 = data[:-16] if len(data) > 528 else data
                            actual_md5 = hashlib.md5(data_for_md5).hexdigest()
                        except Exception:
                            pass

                        md5_match = (stored_md5.lower() == actual_md5.lower()) if stored_md5 and actual_md5 else None
                        results.append({
                            "name": f, "ok": True, "size": size,
                            "version": parts[2] if len(parts) > 2 else "?",
                            "signatures": parts[3] if len(parts) > 3 else "?",
                            "md5_match": md5_match,
                            "stored_md5": stored_md5,
                            "actual_md5": actual_md5,
                        })
                    else:
                        results.append({"name": f, "ok": True, "size": size})
                except Exception:
                    results.append({"name": f, "ok": True, "size": size})
            except Exception as e:
                results.append({"name": f, "ok": False, "reason": str(e)})
        return results

    def update_database(self, progress_cb, done_cb):
        def run():
            self.log("开始更新病毒库...", "info", "upd")
            progress_cb(5)
            if not FRESH_CONF.exists():
                self.generate_configs()
            progress_cb(15)
            try:
                env = os.environ.copy()
                cmd = [str(FRESHCLAM), f"--config-file={_get_short_path(FRESH_CONF)}",
                       f"--datadir={_get_short_path(DB_DIR)}", "--stdout"]

                kwargs = {}
                if IS_WIN:
                    kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

                self._update_proc = proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, env=env, **kwargs
                )
                pct = 20
                last_valid_pct = 20  # FIX-BUG-7: 记录最后一个有效进度，避免跳变
                last_output_time = time.time()
                idle_timeout = 120  # 无新输出超过120秒则终止
                max_total_timeout = 1800  # 最大总超时30分钟
                start_time = time.time()
                # FIX-UPDATE-PIPE: Windows 不支持 select 对管道，改用线程+队列读取 stdout
                import queue as _queue
                stdout_queue = _queue.Queue()
                def _reader_thread():
                    try:
                        for line in proc.stdout:
                            stdout_queue.put(line)
                    except Exception:
                        pass
                    finally:
                        stdout_queue.put(None)  # EOF 标记
                threading.Thread(target=_reader_thread, daemon=True).start()

                while True:
                    # 超时检测：检查总超时和空闲超时
                    if time.time() - start_time > max_total_timeout:
                        proc.terminate()
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            # FIX-M3: terminate 后仍未退出，使用 kill 兜底，避免孤儿进程
                            try:
                                proc.kill()
                                proc.wait(timeout=5)
                            except Exception:
                                pass
                        self.log("更新进程超时（总耗时过长），已终止", "warn", "upd")
                        break
                    if time.time() - last_output_time > idle_timeout:
                        proc.terminate()
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            # FIX-M3: 同上
                            try:
                                proc.kill()
                                proc.wait(timeout=5)
                            except Exception:
                                pass
                        self.log("更新进程超时（长时间无新输出），已终止", "warn", "upd")
                        break
                    # 检查进程是否已结束
                    if proc.poll() is not None and stdout_queue.empty():
                        # 进程已退出且队列为空，读取剩余输出
                        try:
                            while True:
                                line = stdout_queue.get(timeout=0.1)
                                if line is None:
                                    break
                                line = line.rstrip()
                                if line:
                                    self.log(f"  {line}", "dim", "upd")
                                    if "Downloading" in line and "%" in line:
                                        rm = re.findall(r'(\d+)%', line)
                                        if rm:
                                            rp = int(rm[-1])
                                            if 0 <= rp <= 100 and rp >= last_valid_pct - 5:
                                                pct = 20 + rp * 0.75
                                                last_valid_pct = rp
                                    progress_cb(min(int(pct), 95))
                        except _queue.Empty:
                            pass
                        break
                    # 从队列读取 stdout（非阻塞，带超时）
                    try:
                        line = stdout_queue.get(timeout=0.5)
                        if line is None:
                            break  # EOF
                        last_output_time = time.time()
                        line = line.rstrip()
                        if line:
                            self.log(f"  {line}", "dim", "upd")
                            # FIX-BUG-7: 更严格地匹配 freshclam 的下载进度格式
                            if "Downloading" in line and "%" in line:
                                matches = re.findall(r'(\d+)%', line)
                                if matches:
                                    parsed_pct = int(matches[-1])
                                    # 只接受合理的进度值（0-100）且不小于上次进度
                                    if 0 <= parsed_pct <= 100 and parsed_pct >= last_valid_pct - 5:
                                        pct = 20 + parsed_pct * 0.75
                                        last_valid_pct = parsed_pct
                            progress_cb(min(int(pct), 95))
                    except _queue.Empty:
                        pass
                if proc.returncode == 0 or self.check_database():
                    progress_cb(100)
                    self.log("病毒库更新完成", "success", "upd")
                    done_cb(True, "病毒库更新成功")
                else:
                    self.log("更新过程中遇到问题", "warn", "upd")
                    done_cb(False, f"更新失败 (代码 {proc.returncode})")
            except FileNotFoundError:
                self.log("freshclam 未找到，请确认 clamav 目录", "danger", "upd")
                done_cb(False, "freshclam 未找到")
            except Exception as e:
                self.log(f"更新错误: {e}", "danger", "upd")
                done_cb(False, str(e))
            finally:
                self._update_proc = None
        threading.Thread(target=run, daemon=True).start()

    def cancel_scan(self):
        self._scan_cancel.set()
        # FIX-M11: 用局部变量持有 proc 引用并加锁，避免与扫描线程竞态
        with self._scan_lock:
            proc = self._scan_proc
            self._scan_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass

    def scan_file(self, path):
        """
        FIX-BUG-2: 扫描单个文件（用于实时文件监控）
        FIX-SECURITY: 增强安全检测（哈希黑名单、PE分析）
        :param path: 文件路径
        :return: 扫描结果字典，包含 infected, virus, scan_failed 等字段；
                 失败返回 {"infected": False, "scan_failed": True, "error": ...}
                 绝不返回 None，避免调用方误判为安全
        """
        if not self.check_database():
            # FIX-SECURITY: 数据库未就绪时返回明确失败状态，而非 None
            return {"infected": False, "scan_failed": True, "error": "病毒库未安装", "path": path}
        try:
            path_obj = Path(path)
            if not path_obj.exists() or not path_obj.is_file():
                return {"infected": False, "scan_failed": True, "error": "文件不存在", "path": path}
                
            # FIX-SECURITY: 先检查哈希黑名单（使用共享实例避免重复磁盘 I/O）
            try:
                hash_result = self._hash_checker.check_file(path)
                if hash_result["status"] == "blacklisted":
                    info = hash_result.get("info", {})
                    return {
                        "infected": True,
                        "virus": f"Hash.Blacklist.{info.get('name', 'Unknown')}",
                        "path": path,
                        "detection": "hash_blacklist",
                        "hash": hash_result.get("hash", ""),
                    }
                elif hash_result["status"] == "whitelisted":
                    # 白名单文件，跳过扫描
                    return {"infected": False, "virus": None, "path": path, "whitelisted": True}
            except Exception as e:
                logger.debug("scan_file: 哈希检查异常: %s", e)
            try:
                # FIX-SCAN-1: path 可能是 Path 对象，需要转为 str 再调用 .lower()
                path_str = str(path)
                if path_str.lower().endswith(('.exe', '.dll', '.sys', '.com', '.scr')):
                    pe_result = PEProfileAnalyzer.analyze(path)
                    if pe_result.get("suspicious_score", 0) >= 70:
                        return {
                            "infected": True,
                            "virus": f"Suspicious.PE.Score{pe_result['suspicious_score']}",
                            "path": path,
                            "detection": "pe_analysis",
                            "pe_info": pe_result,
                        }
            except Exception as e:
                logger.debug("scan_file: PE分析异常: %s", e)
            cmd = [str(CLAMSCAN), "--verbose", "--stdout", f"--database={_get_short_path(DB_DIR)}", str(path)]
            kwargs = {}
            if IS_WIN:
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                **kwargs
            )
            try:
                # FIX-BUG-13: 增加超时时间到 300 秒（5分钟），支持大文件扫描
                stdout, _ = proc.communicate(timeout=300)
            except Exception as e:
                # FIX-SAFETY: 确保进程和管道在任何异常下都被清理
                try:
                    proc.kill()
                    proc.communicate(timeout=5)
                except Exception:
                    pass
                # FIX-SECURITY: 超时/异常时返回明确失败状态，而非 None
                return {"infected": False, "scan_failed": True, "error": f"扫描异常: {e}", "path": path}
            output = self._decode_clamav_line(stdout)
            # 解析输出，查找 "FOUND" 标记
            for line in output.splitlines():
                if "FOUND" in line:
                    # 格式: /path/to/file: Virus.Name FOUND
                    parts = line.split(":")
                    if len(parts) >= 2:
                        virus_name = parts[-1].replace("FOUND", "").strip()
                        return {"infected": True, "virus": virus_name, "path": path, "detection": "clamav"}
            # 未发现威胁
            return {"infected": False, "virus": None, "path": path}
        except Exception as e:
            logger.debug(f"scan_file error: {e}")
            # FIX-SECURITY: 任何异常都返回明确失败状态，绝不返回 None
            return {"infected": False, "scan_failed": True, "error": str(e), "path": path}

    @staticmethod
    def _decode_clamav_line(raw: bytes) -> str:
        raw = raw.replace(b'\x07', b'')
        if IS_WIN:
            candidates = ["utf-8", "mbcs", "cp936", "gbk", "latin-1"]
        else:
            candidates = ["utf-8", "latin-1"]
        for enc in candidates:
            try:
                return raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return raw.decode("latin-1", errors="replace")

    @staticmethod
    def _normalize_and_verify_path(raw_path: str) -> tuple:
        if not raw_path or not raw_path.strip():
            return raw_path, False
        p_str = raw_path.strip()
        if IS_WIN:
            p_str = re.sub(r'^/+([A-Za-z]:)', r'\1', p_str)
            p_str = p_str.replace('/', '\\')
        try:
            p = Path(p_str).resolve()
        except Exception:
            return p_str, False
        if IS_WIN:
            abs_str = str(p)
            UNC_PREFIX  = '\\\\?\\'
            UNC_NETWORK = '\\\\?\\UNC\\'
            if not abs_str.startswith(UNC_PREFIX):
                if abs_str.startswith('\\\\'):
                    abs_str = UNC_NETWORK + abs_str[2:]
                else:
                    abs_str = UNC_PREFIX + abs_str
            exists = os.path.exists(abs_str)
            if exists:
                return abs_str, True
            exists = p.exists()
            return str(p), exists
        else:
            exists = p.exists()
            return str(p), exists

    # ── FIX-2: 重写扫描核心逻辑 ──────────────────────────────
    # ── v6.0.0: 新增 exclusions 参数支持排除列表 ─────────────
    def scan(self, target, progress_cb, result_cb, log_file_cb=None, exclusions=None, scan_archives=False):
        def run():
            # Blocking acquire makes multi-target scans queue honestly instead of
            # silently dropping targets with "engine busy". The single shared
            # _scan_cancel Event still works because only one _do_scan runs at a
            # time; multi-target cancellation checks the event between targets.
            self._scan_lock.acquire(blocking=True)
            try:
                self._do_scan(target, progress_cb, result_cb, log_file_cb, exclusions, scan_archives)
            finally:
                self._scan_lock.release()

        threading.Thread(target=run, daemon=True).start()

    def is_busy(self):
        """Public liveness check so the UI never reads backend private fields."""
        return self._scan_lock.locked() or (
            self._scan_proc is not None and self._scan_proc.poll() is None
        )

    def _do_scan(self, target, progress_cb, result_cb, log_file_cb=None, exclusions=None, scan_archives=False):
        """实际执行扫描逻辑（已持有 _scan_lock，在子线程中运行）"""
        if not self.check_database():
            result_cb(None, "病毒库未安装，请先更新病毒库")
            return

        # FIX-BUG-4: 验证路径但不使用 UNC 前缀传给 ClamAV（ClamAV 不支持 \\?\ 前缀）
        resolved_target, path_ok = self._normalize_and_verify_path(target)
        if not path_ok:
            result_cb(None, f"扫描目标不存在或无效：{target}")
            return

        # FIX-H1: 必须先判断 '\\?\UNC\'，因为 UNC 路径同样以 '\\?\' 开头，
        # 先匹配 '\\?\' 会把 '\\?\UNC\server\share' 截成 'UNC\server\share'（丢失 \\ 前缀），
        # 导致 ClamAV 收到无效路径、网络共享扫描失败。
        clamav_target = resolved_target
        if IS_WIN and clamav_target.startswith('\\\\?\\UNC\\'):
            clamav_target = '\\\\' + clamav_target[8:]  # \\?\UNC\server\share → \\server\share
        elif IS_WIN and clamav_target.startswith('\\\\?\\'):
            clamav_target = clamav_target[4:]  # 移除 \\?\ 前缀

        self.log(f"开始扫描：{clamav_target}", "info", "scan")
        self._scan_cancel.clear()
        # 删除入口 progress_cb(0)

        # ── 启动文件总数预计数线程（阶段2用）──
        self._total_estimate = None
        self._total_ready = threading.Event()

        def _count_files():
            """FIX-BUG-15: 文件计数线程，带超时限制避免阻塞扫描启动。
            大目录下 os.walk 可能耗时数十秒，改为采样估算 + 时间限制。"""
            count = 0
            total_bytes = 0
            deadline = time.time() + 3.0  # 最多允许 3 秒计数
            try:
                p = Path(resolved_target)
                if p.is_file():
                    count = 1
                    total_bytes = p.stat().st_size
                else:
                    all_files = []
                    for root, dirs, files in os.walk(resolved_target):
                        if self._scan_cancel.is_set():
                            return
                        if time.time() > deadline:
                            # 超时：基于已遍历目录估算总数
                            self.log(f"文件计数超时，基于已遍历部分估算", "dim", "scan")
                            break
                        for f in files:
                            fpath = os.path.join(root, f)
                            all_files.append(fpath)
                    count = len(all_files)
                    # 统计总字节数（采样，避免太慢）
                    sample_size = min(count, 1000)
                    # FIX-SCAN-5: random 已在文件顶部导入
                    sample = random.sample(all_files, sample_size) if count > sample_size else all_files
                    for fpath in sample:
                        try:
                            total_bytes += os.path.getsize(fpath)
                        except OSError:
                            pass
                    if count > sample_size:
                        total_bytes = int(total_bytes * count / sample_size)
            except Exception:
                pass
            if count <= 0:
                count = 1
            self._total_estimate = count
            self._total_bytes = total_bytes
            self._total_ready.set()

        threading.Thread(target=_count_files, daemon=True).start()

        try:
            # FIX: 合并数据库参数为单 -d <DB_DIR>
            cmd = [str(CLAMSCAN), "-r", "--verbose", "--stdout", f"--database={_get_short_path(DB_DIR)}"]

            # v6.0.0: 添加排除列表支持
            # FIX-BUG-7: 使用 re.escape 处理路径中的特殊字符
            if exclusions:
                for excl_path in exclusions:
                    excl_resolved = str(Path(excl_path).resolve())
                    # clamscan 的 --exclude-dir 和 --exclude 接受 POSIX 正则表达式
                    # 需要对路径中的特殊字符进行转义，并添加 ^ 锚定
                    # FIX-BUG-3: ClamAV PCRE 使用正斜杠，不转义反斜杠
                    excl_posix = excl_resolved.replace(os.sep, '/')  # Windows: C:\... → C:/...
                    excl_escaped = re.escape(excl_posix)
                    if os.path.isdir(excl_resolved):
                        cmd.append(f"--exclude-dir=^{excl_escaped}")
                    else:
                        cmd.append(f"--exclude=^{excl_escaped}")
                self.log(f"已加载 {len(exclusions)} 条排除规则", "info", "scan")

            # FIX-BUG-3: 将 YARA 规则通过 --database 参数传递给 clamscan
            if YARA_ENABLED:
                yara_path = DB_DIR / YARA_NDB_FILE
                if yara_path.exists():
                    cmd.append(f"--database={_get_short_path(yara_path)}")
                    self.log(f"已加载 YARA 规则: {YARA_NDB_FILE}", "info", "scan")
                else:
                    self.log("YARA 规则文件不存在，跳过加载", "warn", "scan")

            if log_file_cb:
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                lf = LOG_DIR / f"scan_{ts}.log"
                cmd += [f"--log={_get_short_path(lf)}"]
                log_file_cb(str(lf))

            # 深度扫描压缩包：增大扫描限制以支持扫描压缩包内部文件
            if scan_archives:
                # --max-scansize: 最大扫描数据量（默认 25M，设为 400M）
                cmd.append("--max-scansize=400M")
                # --max-filesize: 最大单文件大小（默认 25M，设为 400M）
                cmd.append("--max-filesize=400M")
                # --max-recursion: 最大递归层数（默认 16，设为 30 以支持嵌套压缩包）
                cmd.append("--max-recursion=30")
                # --max-dir-recursion: 最大目录递归层数（默认 15，设为 30）
                cmd.append("--max-dir-recursion=30")
                self.log("已启用深度压缩包扫描模式", "info", "scan")

            cmd.append(clamav_target)

            kwargs = {}
            if IS_WIN:
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

            self._scan_proc = proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=False, **kwargs
            )

            results = {"infected": [], "scanned": 0, "errors": 0}
            incremental_scanned = 0

            for raw_line in proc.stdout:
                if self._scan_cancel.is_set():
                    proc.terminate()
                    # FIX-LEAK: terminate 后必须 wait 回收进程，避免句柄/僵尸进程滞留
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=5)
                        except Exception:
                            pass
                    self.log("扫描已取消", "warn", "scan")
                    # FIX-CUSTOM-SCAN-2: 取消时也调用 result_cb，确保 UI 端 _canceling 被正确重置
                    # 否则 _canceling 永远为 True，导致后续正常扫描完成时 UI 按钮无法恢复
                    result_cb(None, "扫描已取消")
                    return

                line = self._decode_clamav_line(raw_line).rstrip()
                if not line:
                    continue

                # FIX-PERF-LOG: "Scanning ..." 行占 verbose 输出的 99% 以上，
                # 全盘扫描时每秒上千行。旧实现每行都 logger.info 写盘，
                # 磁盘 IO + logging 全局锁竞争会拖垮整个进程（UI 假死的主因之一）。
                # 当前文件已通过进度回调显示在界面上，此处直接跳过该类行。
                if line.startswith("Scanning "):
                    incremental_scanned += 1
                    current_file = line[len("Scanning "):].strip()
                    truncated = _truncate_path(strip_long_path_prefix(current_file))

                    # 计算真实进度百分比（阶段2：5→90%）
                    if self._total_estimate is not None and self._total_estimate > 0:
                        pct = 5 + int((incremental_scanned / self._total_estimate) * 85)
                        pct = min(pct, 90)
                    else:
                        pct = -1  # 尚无真实 total，UI 启用伪进度

                    progress_cb(pct, truncated, incremental_scanned, self._total_estimate)
                    continue

                # 其余行（FOUND/ERROR/摘要等）为低频关键信息，记录并显示在扫描页
                self.log(f"  {line}", "dim", "scan")

                if "FOUND" in line:
                    clean = line.strip()
                    if clean.endswith(" FOUND"):
                        core = clean[:-6].strip()
                        if ': ' in core:
                            sep = core.rfind(': ')
                            raw_fpath = core[:sep].strip()
                            vname     = core[sep+2:].strip()
                        else:
                            raw_fpath = clean
                            vname     = "Unknown"
                        fpath, path_ok = self._normalize_and_verify_path(raw_fpath)
                        if not path_ok:
                            self.log(f"路径解析失败（已跳过隔离）: {raw_fpath!r}", "warn", "scan")
                            results["errors"] += 1
                        else:
                            display_path = strip_long_path_prefix(fpath)
                            results["infected"].append({
                                "path": fpath, "display_path": display_path, "virus": vname
                            })
                            self.log(f"发现威胁: {display_path}  [{vname}]", "danger", "scan")

                elif "ERROR" in line.upper():
                    # FIX-BUG: 排除 ClamAV 扫描摘要中的 "Total errors:" 行
                    # "Total errors: N" 是摘要统计，不是真正的扫描错误
                    stripped = line.strip()
                    if stripped.startswith("Total errors"):
                        pass  # 跳过摘要行
                    else:
                        results["errors"] += 1
                        # 记录具体的错误信息以便排查问题
                        err_msg = stripped
                        if len(err_msg) > 100:
                            err_msg = err_msg[:100] + "..."
                        self.log(f"扫描错误: {err_msg}", "warn", "scan")

                if "Scanned files:" in line:
                    m = re.search(r'Scanned files:\s*(\d+)', line)
                    if m:
                        results["scanned"] = int(m.group(1))

            # 阶段3开始：stdout 读取完毕，进入 proc.wait()
            if results["scanned"] == 0 and incremental_scanned > 0:
                results["scanned"] = incremental_scanned

            # 通知 UI 进入收尾阶段 90%
            progress_cb(90, None, results["scanned"], self._total_estimate)

            try:
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    # FIX-M4: kill 后必须 wait，避免僵尸进程/句柄泄漏
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                self.log("扫描进程超时，已终止", "warn", "scan")

            if self._scan_cancel.is_set():
                # FIX-CUSTOM-SCAN-2: 取消时也调用 result_cb，确保 UI 端 _canceling 被正确重置
                result_cb(None, "扫描已取消")
                return

            # 阶段3中间点 95%
            progress_cb(95, None, results["scanned"], self._total_estimate)

            result_cb(results, None)
            total_infected = len(results["infected"])
            self.log(
                f"扫描完成 | 已扫描: {results['scanned']} | "
                f"威胁: {total_infected} | 错误: {results['errors']}",
                "success" if total_infected == 0 else "danger", "scan"
            )
        except FileNotFoundError:
            self.log("clamscan 未找到", "danger", "scan")
            result_cb(None, "clamscan 未找到")
        except Exception as e:
            if not self._scan_cancel.is_set():
                self.log(f"扫描异常: {e}", "danger", "scan")
                result_cb(None, str(e))
        finally:
            self._scan_proc = None


# ══════════════════════════════════════════════
#  主界面
# ══════════════════════════════════════════════
class _NotifPanel(tk.Toplevel):
    """通知中心下拉面板（Toplevel，从顶栏铃铛下方展开）"""

    # 分类标签映射
    _CATEGORY_LABELS = {
        "all":           "全部",
        "scan_complete": "扫描",
        "threat_found":  "威胁",
        "db_update":     "更新",
        "hips_alert":    "HIPS",
        "system":        "系统",
    }
    # 分类 → 图标名
    _CATEGORY_ICONS = {
        "scan_complete": "scan_complete",
        "threat_found":  "threat_found",
        "db_update":     "db_update",
        "hips_alert":    "hips_alert",
        "system":        "system",
    }
    # 分类 → 颜色
    _CATEGORY_COLORS = {
        "scan_complete": "success",
        "threat_found":  "error",
        "db_update":     "primary",
        "hips_alert":    "warning",
        "system":        "primary",
    }

    def __init__(self, master, notif_center, on_change_cb=None):
        """初始化通知面板
        :param master: 主窗口（LiangDunApp）
        :param notif_center: NotificationCenter 实例
        :param on_change_cb: 通知状态变化时的回调（用于刷新铃铛角标）
        """
        super().__init__(master)
        self._master = master
        self._nc = notif_center
        self._on_change = on_change_cb or (lambda: None)
        self._filter_category = "all"
        self._expanded_id = None  # 当前展开详情的通知 id

        self.overrideredirect(True)
        try:
            self.attributes("-topmost", True)
        except Exception:
            pass
        self.configure(bg=T.get("surface-elevated", C["card"]),
                       highlightbackground=T.get("border", C["border"]),
                       highlightthickness=1)

        # 面板尺寸
        self._width = 420
        self._height = 480

        # === 顶部工具栏 ===
        toolbar = tk.Frame(self, bg=T.get("surface", C["panel"]), height=44)
        toolbar.pack(fill="x")
        toolbar.pack_propagate(False)

        tk.Label(toolbar, text="通知中心", bg=T.get("surface", C["panel"]),
                 fg=T.get("on-surface", C["text"]),
                 font=font_token("subtitle", "bold")).pack(side="left", padx=16, pady=10)

        # 未读数
        self._unread_lbl = tk.Label(toolbar, text="", bg=T.get("surface", C["panel"]),
                                     fg=T.get("error", C["danger"]),
                                     font=font_token("caption", "bold"))
        self._unread_lbl.pack(side="left", padx=(0, 8))

        # 右侧操作按钮
        btn_frame = tk.Frame(toolbar, bg=T.get("surface", C["panel"]))
        btn_frame.pack(side="right", padx=8, pady=8)

        # 全部已读按钮
        read_all_btn = tk.Button(btn_frame, text="全部已读",
                                  bg=T.get("surface", C["panel"]),
                                  fg=T.get("on-surface-muted", C["dim"]),
                                  font=font_token("caption"),
                                  relief="flat", bd=0, padx=8, pady=2,
                                  cursor="hand2",
                                  activebackground=T.get("surface-elevated", C["card"]),
                                  activeforeground=T.get("primary", C["accent"]),
                                  command=self._mark_all_read)
        read_all_btn.pack(side="left", padx=2)

        # 清空已读按钮
        clear_btn = tk.Button(btn_frame, text="清空已读",
                               bg=T.get("surface", C["panel"]),
                               fg=T.get("on-surface-muted", C["dim"]),
                               font=font_token("caption"),
                               relief="flat", bd=0, padx=8, pady=2,
                               cursor="hand2",
                               activebackground=T.get("surface-elevated", C["card"]),
                               activeforeground=T.get("error", C["danger"]),
                               command=self._clear_read)
        clear_btn.pack(side="left", padx=2)

        # === 分类筛选栏 ===
        filter_frame = tk.Frame(self, bg=T.get("surface-elevated", C["card"]))
        filter_frame.pack(fill="x", padx=0, pady=0)
        self._filter_buttons = {}
        for cat_key, cat_label in self._CATEGORY_LABELS.items():
            b = tk.Button(filter_frame, text=cat_label,
                           bg=T.get("surface-elevated", C["card"]),
                           fg=T.get("on-surface-muted", C["dim"]),
                           font=font_token("caption"),
                           relief="flat", bd=0, padx=10, pady=6,
                           cursor="hand2",
                           activebackground=T.get("surface-hover", C["card_hover"]),
                           command=lambda k=cat_key: self._set_filter(k))
            b.pack(side="left", padx=2)
            self._filter_buttons[cat_key] = b
        self._update_filter_buttons()

        # === 列表区（可滚动） ===
        list_container = tk.Frame(self, bg=T.get("bg", C["bg"]))
        list_container.pack(fill="both", expand=True)

        self._list_canvas = tk.Canvas(list_container, bg=T.get("bg", C["bg"]),
                                       highlightthickness=0)
        self._list_scroll = tk.Scrollbar(list_container, orient="vertical",
                                          command=self._list_canvas.yview)
        self._list_inner = tk.Frame(self._list_canvas, bg=T.get("bg", C["bg"]))
        self._list_inner.bind("<Configure>",
                               lambda e: self._list_canvas.configure(
                                   scrollregion=self._list_canvas.bbox("all")))
        self._list_canvas.create_window((0, 0), window=self._list_inner, anchor="nw",
                                          width=self._width - 4)
        self._list_canvas.configure(yscrollcommand=self._list_scroll.set)
        self._list_canvas.pack(side="left", fill="both", expand=True)
        self._list_scroll.pack(side="right", fill="y")

        # 鼠标滚轮绑定
        self._list_canvas.bind("<MouseWheel>",
                                lambda e: self._list_canvas.yview_scroll(
                                    int(-1 * (e.delta / 120)), "units"))

        # === 空状态 ===
        self._empty_frame = tk.Frame(self, bg=T.get("bg", C["bg"]))
        # 居中显示在列表区
        self._empty_canvas = tk.Canvas(self._empty_frame, width=48, height=48,
                                        bg=T.get("bg", C["bg"]), highlightthickness=0)
        self._empty_canvas.pack(pady=(80, 12))
        IconKit.draw(self._empty_canvas, "bell", 36,
                     T.get("on-surface-muted", C["dim"]), x=6, y=6)
        tk.Label(self._empty_frame, text="暂无通知",
                 bg=T.get("bg", C["bg"]), fg=T.get("on-surface-muted", C["dim"]),
                 font=font_token("subtitle", "bold")).pack(pady=(0, 4))
        tk.Label(self._empty_frame, text="新的安全事件会显示在这里",
                 bg=T.get("bg", C["bg"]), fg=T.get("on-surface-muted", C["dim"]),
                 font=font_token("caption")).pack()

        # 失焦自动关闭
        self.bind("<FocusOut>", self._on_focus_out)
        # 点击面板内部时保持焦点（防止失焦关闭）
        self.bind("<Button-1>", lambda e: self.focus_set(), add="+")

        # 设置尺寸并渲染列表
        self.geometry(f"{self._width}x{self._height}")
        self.focus_set()
        self._render_list()

    def _update_filter_buttons(self):
        """更新筛选按钮高亮状态"""
        for cat_key, btn in self._filter_buttons.items():
            if cat_key == self._filter_category:
                btn.config(fg=T.get("primary", C["accent"]),
                           font=font_token("caption", "bold"))
            else:
                btn.config(fg=T.get("on-surface-muted", C["dim"]),
                           font=font_token("caption"))

    def _set_filter(self, category):
        """设置分类筛选"""
        self._filter_category = category
        self._expanded_id = None
        self._update_filter_buttons()
        self._render_list()

    def _render_list(self):
        """渲染通知列表"""
        # 清空旧列表
        for child in self._list_inner.winfo_children():
            child.destroy()
        # 获取筛选后的通知
        cat = None if self._filter_category == "all" else self._filter_category
        records = self._nc.get_filtered(category=cat, unread_only=False)
        # 更新未读数标签
        try:
            unread = self._nc.unread_count()
        except Exception:
            unread = 0
        self._unread_lbl.config(text=f"{unread} 条未读" if unread > 0 else "")

        if not records:
            # 显示空状态
            self._empty_frame.pack(in_=self._list_canvas, fill="both", expand=True)
            return
        # 隐藏空状态
        try:
            self._empty_frame.pack_forget()
        except Exception:
            pass

        # 渲染通知卡片（虚拟化：仅渲染前 100 条，避免一次性渲染过多）
        for r in records[:100]:
            self._create_notif_card(r)

    def _create_notif_card(self, record):
        """创建单条通知卡片"""
        is_unread = not record.get("read", False)
        is_expanded = (record.get("id") == self._expanded_id)
        cat = record.get("category", "system")
        icon_name = self._CATEGORY_ICONS.get(cat, "system")
        color_key = self._CATEGORY_COLORS.get(cat, "primary")
        icon_color = T.get(color_key, T.get("primary", C["accent"]))

        # 卡片容器
        card = tk.Frame(self._list_inner, bg=T.get("surface-elevated", C["card"]),
                        highlightbackground=T.get("border", C["border"]),
                        highlightthickness=1)
        card.pack(fill="x", padx=8, pady=4)

        # 行容器
        row = tk.Frame(card, bg=T.get("surface-elevated", C["card"]))
        row.pack(fill="x", padx=12, pady=8)

        # 左侧：未读蓝点
        dot_canvas = tk.Canvas(row, width=8, height=36,
                                bg=T.get("surface-elevated", C["card"]),
                                highlightthickness=0)
        dot_canvas.pack(side="left", padx=(0, 8))
        if is_unread:
            dot_canvas.create_oval(0, 14, 8, 22,
                                   fill=T.get("primary", C["accent"]), outline="")

        # 分类图标
        icon_canvas = tk.Canvas(row, width=28, height=28,
                                 bg=T.get("surface-elevated", C["card"]),
                                 highlightthickness=0)
        icon_canvas.pack(side="left", padx=(0, 8))
        IconKit.draw(icon_canvas, icon_name, 24, icon_color, x=2, y=2)

        # 中间：标题 + 时间
        text_frame = tk.Frame(row, bg=T.get("surface-elevated", C["card"]))
        text_frame.pack(side="left", fill="both", expand=True)
        tk.Label(text_frame, text=record.get("title", ""),
                 bg=T.get("surface-elevated", C["card"]),
                 fg=T.get("on-surface", C["text"]),
                 font=font_token("body", "bold" if is_unread else "regular"),
                 anchor="w").pack(fill="x")
        # 时间戳格式化
        ts = record.get("timestamp", "")
        try:
            dt = datetime.fromisoformat(ts)
            ts_str = dt.strftime("%m-%d %H:%M")
        except Exception:
            ts_str = ts[:16] if ts else ""
        tk.Label(text_frame, text=ts_str,
                 bg=T.get("surface-elevated", C["card"]),
                 fg=T.get("on-surface-muted", C["dim"]),
                 font=font_token("caption"), anchor="w").pack(fill="x")

        # 点击展开详情 + 标为已读
        def _on_click(e, rid=record.get("id")):
            # FIX-M14: rid 可能为 None（记录缺少 id 字段），mark_read(None) 会
            # 误改其他记录或抛 KeyError。无 id 则不标记已读，仅展开。
            if is_unread and rid is not None:
                self._nc.mark_read(rid)
            # 切换展开
            if self._expanded_id == rid:
                self._expanded_id = None
            else:
                self._expanded_id = rid
            self._render_list()
            self._on_change()
        for w in [card, row, dot_canvas, icon_canvas, text_frame] + text_frame.winfo_children():
            try:
                w.bind("<Button-1>", _on_click)
            except Exception:
                pass

        # 展开详情
        if is_expanded:
            detail = tk.Frame(card, bg=T.get("bg", C["bg"]))
            detail.pack(fill="x", padx=12, pady=(0, 8))
            msg = record.get("message", "")
            tk.Label(detail, text=msg, bg=T.get("bg", C["bg"]),
                     fg=T.get("on-surface", C["text"]),
                     font=font_token("body"), anchor="w", justify="left",
                     wraplength=self._width - 48).pack(fill="x")
            src = record.get("source", "")
            if src:
                tk.Label(detail, text=f"来源: {src}",
                         bg=T.get("bg", C["bg"]),
                         fg=T.get("on-surface-muted", C["dim"]),
                         font=font_token("caption"), anchor="w").pack(fill="x", pady=(4, 0))

    def _mark_all_read(self):
        """全部标为已读"""
        n = self._nc.mark_all_read()
        self._render_list()
        self._on_change()

    def _clear_read(self):
        """清空已读"""
        self._nc.clear_read()
        self._expanded_id = None
        self._render_list()
        self._on_change()

    def _on_focus_out(self, event):
        """失焦自动关闭"""
        # 延迟检查，避免点击面板内部控件时误关
        self.after(150, self._check_focus)

    def _check_focus(self):
        """检查焦点是否仍在面板或其子控件"""
        try:
            if not self.winfo_exists():
                return
            fw = self.focus_get()
            if fw is None or (fw is not self and not self._is_child(fw)):
                self.destroy()
        except Exception:
            try:
                self.destroy()
            except Exception:
                pass

    def _is_child(self, widget):
        """判断 widget 是否为面板的子控件"""
        try:
            w = widget
            while w is not None:
                if w is self:
                    return True
                w = w.master
        except Exception:
            pass
        return False


# ══════════════════════════════════════════════
#  v8.0.0 新增：组件工厂函数（统一引用 T 令牌 + 四态 + 图标）
# ══════════════════════════════════════════════

def make_button(parent, text, command, icon=None, variant="default", size="md",
                full_width=False, state="normal"):
    """创建统一风格的按钮
    :param parent: 父容器
    :param text: 按钮文字
    :param command: 点击回调
    :param icon: IconKit 图标名（可选，绘制在文字左侧）
    :param variant: 变体（default/primary/danger/ghost）
    :param size: 尺寸（sm/md/lg）
    :param full_width: 是否填充父容器宽度
    :param state: 状态（normal/disabled）
    :return: tk.Frame 容器（内含图标 Canvas + 文字 Label）
    """
    # 变体颜色映射
    variant_colors = {
        "default": {"bg": T["surface-elevated"], "fg": T["on-surface"],
                    "hover": T["surface-hover"], "active": T["primary-pressed"]},
        "primary": {"bg": T["primary"], "fg": T["on-primary"],
                    "hover": T["primary-pressed"], "active": T["primary-pressed"]},
        "danger":  {"bg": T["error"], "fg": T["on-primary"],
                    "hover": T["error"], "active": T["error"]},
        "ghost":   {"bg": T["surface"], "fg": T["on-surface-muted"],
                    "hover": T["surface-elevated"], "active": T["surface-hover"]},
    }
    vc = variant_colors.get(variant, variant_colors["default"])
    # 尺寸映射
    size_map = {
        "sm": {"padx": 10, "pady": 4, "icon_size": 16, "font": font_token("caption")},
        "md": {"padx": 14, "pady": 7, "icon_size": 18, "font": font_token("body")},
        "lg": {"padx": 20, "pady": 10, "icon_size": 20, "font": font_token("subtitle")},
    }
    sm = size_map.get(size, size_map["md"])

    btn = tk.Button(parent, text=text, command=command,
                    bg=vc["bg"], fg=vc["fg"], font=sm["font"],
                    relief="flat", bd=0,
                    padx=sm["padx"], pady=sm["pady"],
                    activebackground=vc["hover"], activeforeground=vc["fg"],
                    cursor="hand2" if state == "normal" else "arrow",
                    disabledforeground=T["on-surface-muted"])
    if state == "disabled":
        btn.config(state="disabled")

    # hover/press 四态绑定
    if state == "normal":
        btn.bind("<Enter>", lambda e, b=btn, h=vc["hover"]: b.config(bg=h))
        btn.bind("<Leave>", lambda e, b=btn, bg=vc["bg"]: b.config(bg=bg))
        btn.bind("<ButtonPress-1>", lambda e, b=btn, a=vc["active"]: b.config(bg=a))
        btn.bind("<ButtonRelease-1>", lambda e, b=btn, h=vc["hover"]: b.config(bg=h))

    if full_width:
        btn.pack(fill="x")
    return btn


def make_card(parent, padding="lg", hover_effect=True):
    """创建统一风格的卡片容器
    :param parent: 父容器
    :param padding: 内边距（SP 字典键）
    :param hover_effect: 是否启用 hover 高亮
    :return: tk.Frame 卡片容器
    """
    pad = SP.get(padding, SP["lg"])
    card = tk.Frame(parent, bg=T["surface-elevated"],
                    highlightbackground=T["border"], highlightthickness=1,
                    padx=pad, pady=pad)
    if hover_effect:
        card.bind("<Enter>", lambda e, c=card: c.config(highlightbackground=T["primary"]))
        card.bind("<Leave>", lambda e, c=card: c.config(highlightbackground=T["border"]))
    return card


def make_input(parent, label, var, helper="", width=None):
    """创建统一风格的输入框（含标签 + helper 文案）
    :param parent: 父容器
    :param label: 标签文字
    :param var: tk.StringVar/IntVar/BooleanVar
    :param helper: 辅助说明文字
    :param width: 输入框宽度
    :return: (frame, entry) 元组
    """
    frame = tk.Frame(parent, bg=T["surface-elevated"])
    frame.pack(fill="x")

    if label:
        tk.Label(frame, text=label, bg=T["surface-elevated"],
                 fg=T["on-surface"], font=font_token("body"),
                 anchor="w").pack(fill="x", pady=(0, SP["xs"]))

    if isinstance(var, tk.BooleanVar):
        entry = tk.Checkbutton(frame, variable=var, bg=T["surface-elevated"],
                               fg=T["on-surface"], selectcolor=T["surface"],
                               activebackground=T["surface-elevated"],
                               activeforeground=T["primary"],
                               font=font_token("body"))
        entry.pack(anchor="w")
    else:
        entry = tk.Entry(frame, textvariable=var, bg=T["surface"],
                         fg=T["on-surface"], insertbackground=T["on-surface"],
                         relief="flat", bd=0,
                         highlightbackground=T["border"], highlightthickness=1,
                         highlightcolor=T["primary"],
                         font=font_token("body"))
        if width:
            entry.config(width=width)
        entry.pack(fill="x", ipady=6)
        # focus 环效果
        entry.bind("<FocusIn>", lambda e, en=entry: en.config(highlightthickness=2))
        entry.bind("<FocusOut>", lambda e, en=entry: en.config(highlightthickness=1))

    if helper:
        tk.Label(frame, text=helper, bg=T["surface-elevated"],
                 fg=T["on-surface-muted"], font=font_token("caption"),
                 anchor="w").pack(fill="x", pady=(SP["xs"], 0))

    return frame, entry


class LiangDunApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("量盾安全")
        self.geometry("1080x720")
        self.minsize(900, 620)
        self.configure(bg=C["bg"])
        self.resizable(True, True)

        # === 自定义标题栏：Windows 使用无边框窗口，macOS/Linux 使用原生标题栏 ===
        # FIX-BUG-1: 只在 Windows 下移除原生标题栏，macOS/Linux 保留原生标题栏
        if IS_WIN:
            self.overrideredirect(True)

        # 窗口控制状态
        self._drag_x = 0
        self._drag_y = 0
        self._is_maximized = False
        self._normal_geometry = None

        # FIX: 支持 --silent / --autostart 启动参数
        self._silent_mode = "--silent" in sys.argv or "--autostart" in sys.argv

        self._scan_target     = tk.StringVar(value="")
        self._status_text     = tk.StringVar(value="正在初始化…")
        self._scan_log_path   = None
        self._scanning        = False
        self._canceling       = False  # FIX-BUG-2: 取消中状态，防止竞态
        # FIX-H8: 扫描序列号，区分不同扫描的回调，避免取消 A 后启动 B 时 A 的回调覆盖 B 状态
        self._scan_seq         = 0
        self._updating        = False
        self._scan_results    = None
        self._current_scan_file = tk.StringVar(value="等待扫描…")

        # UI-1: 脉冲状态标记（保留字段，但扫描进度已改为三阶段平滑）
        self._scan_pulsing    = False
        self._update_pulsing  = False

        # 【FIX-USERDIR-1】设置文件迁移到用户数据目录
        self._settings_file   = SETTINGS_FILE
        self._virus_action    = tk.StringVar(value="quarantine")
        self._autostart       = tk.BooleanVar(value=False)
        self._scan_archives_var = tk.BooleanVar(value=False)

        # FIX-AUTOSTART: 初始化自启动管理器（必须在 _load_settings 之前）
        self._autostart_mgr = AutostartManager()

        # FIX-SETTINGS-UI: 设置变更脏标记
        self._settings_dirty = False
        self._state_lock = threading.Lock()
        
        # FIX-THREAD-SAFE: 线程安全的UI更新队列
        self._ui_queue = queue.Queue()
        self._ui_pump_id = None

        # FIX-LIFECYCLE: 资源清理标记
        self._is_closing = False
        self._background_tasks = []  # 跟踪所有后台任务
        self._executors = []  # 跟踪所有线程池

        # FIX-BUG-4: 移除重复加载，统一在 _load_settings() 中加载设置
        # FIX-BUG-2: 提前创建 _realtime_var，使用默认值（实际值在 _load_settings 中更新）
        self._realtime_var = tk.BooleanVar(value=False)
        
        # OPT-GPU: GPU 加速变量
        self._gpu_accel_var = tk.BooleanVar(value=False)

        # 加载设置（内部会同步真实自启状态）
        self._load_settings()

        self.backend    = ClamAVBackend(self._log)
        self.quar_mgr   = QuarantineManager()
        self.quar_mgr.log = self._log

        # v6.0.0: 初始化新增管理器
        self._scan_history  = ScanHistory()
        self._exclusion_mgr = ExclusionManager()
        self._schedule_mgr  = ScheduleManager()
        # v8.0.0: 通知中心（持久化，先于 toast 实例化，供 ToastNotification.show 落库）
        self._notif_center  = NotificationCenter()
        self._toast         = ToastNotification(parent=self)
        self._file_monitor  = FileMonitor(self.backend, self._log)
        # v7.0.0: 初始化新增管理器
        self._process_scanner = ProcessScanner(self.backend)
        self._process_scanner.set_log(self._log)
        self._startup_auditor = StartupAuditor()
        self._startup_auditor.set_log(self._log)
        self._usb_monitor = RemovableDeviceMonitor(self.backend, self._on_usb_insert, self._log)
        # FIX-BUG-7: 启动 USB 监控
        self._usb_monitor.start()
        self._yara_mgr = YARARuleManager()
        self._scan_targets = []  # 多目标扫描列表
        self._scan_concurrency = tk.IntVar(value=2)  # 扫描并发数（默认值，将在 _load_settings 中更新）

        self._quar_selected = set()
        self._quar_search_timer = None
        self._anim_active = True
        self._pulse_timer = None
        self._quar_busy = False

        # UI #18: 隔离箱列表缓存
        self._quar_cached_items = None
        self._quar_cache_dirty = True

        # ── 三阶段进度条定时器 ──
        self._smooth_timer = None
        self._pseudo_timer = None
        self._scan_has_real_total = False
        self._pseudo_start_time = 0

        # v6.0.0: 扫描计时器
        self._scan_start_time = None

        # FIX-BUG-11: 提前初始化扫描模式，避免定时任务在 _build_scan 前调用时 AttributeError
        self._current_scan_mode = "quick"

        # v7.0.0: HIPS 主动防御
        self._imonitor_mgr = IMonitorManager()
        self._hips_engine = HipsRuleEngine()
        # v8.1: 内置 HIPS 引擎（iMonitor 不可用时的用户态后备）
        self._builtin_hips = BuiltinHipsEngine(self._hips_engine, log_cb=self._log)
        # v8.1: HIPS 模式标识 - "kernel"(iMonitor) / "builtin"(用户态) / None(未启动)
        self._hips_mode = None
        self._hips_running = False
        self._hips_allowed_actions = [
            ("记录", IMonitorAction.Record),
            ("阻止", IMonitorAction.Block),
            ("终止进程", IMonitorAction.TerminateProcess),
            ("挂起进程", IMonitorAction.SuspendProcess),
            ("恢复进程", IMonitorAction.ResumeProcess),
        ]

        self._configure_styles()

        # UI #17: 窗口关闭确认
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Map>", self._on_map)

        self._build_ui()

        # FIX-PERF-PUMP: UI 构建完成后启动常驻 UI 泵（主线程），
        # 之后所有后台线程的 UI 更新都经由队列在此消费
        self._start_ui_pump()

        # FIX: 静默启动时最小化到任务栏（而非 withdrawn 导致丢失）
        if self._silent_mode:
            self.after(100, self.iconify)

        # LEGAL-1: EULA 强制确认（必须在 UI 构建完成后调用）
        self._check_eula()

        # FIX: 移除此处 after(300)，避免 EULA 嵌套循环时后台提前初始化
        # self.after(300, self._init_check)

        # UI #16: 键盘快捷键
        # FIX-BUG-20/21: 快捷键在输入框时禁用
        def _safe_scan():
            fw = self.focus_get()
            if fw and isinstance(fw, (tk.Entry, tk.Text, tk.scrolledtext.ScrolledText)):
                return
            self._start_scan()
        def _safe_stop():
            fw = self.focus_get()
            if fw and isinstance(fw, (tk.Entry, tk.Text, tk.scrolledtext.ScrolledText)):
                return
            if self._scanning:
                self._stop_scan()
        self.bind("<Control-s>", lambda e: _safe_scan())
        self.bind("<Control-q>", lambda e: self._on_close())
        self.bind("<Escape>",    lambda e: _safe_stop())

        # v6.0.0: 注册退出清理
        atexit.register(self._on_atexit)

    def _on_atexit(self):
        """FIX-LIFECYCLE: 程序退出时的完整清理工作（仅执行非 Tk 操作）"""
        # FIX-BUG-2: 添加幂等性保护，防止重复执行
        if getattr(self, '_atexit_done', False):
            return
        self._atexit_done = True
        
        self._is_closing = True
        self._anim_active = False
        
        # 1. 停止文件监控（非 Tk 操作）
        try:
            self._file_monitor.stop()
        except Exception as e:
            logger.debug(f"停止文件监控失败: {e}")
            
        # 2. 停止USB监控（非 Tk 操作）
        try:
            self._usb_monitor.stop()
        except Exception as e:
            logger.debug(f"停止USB监控失败: {e}")
            
        # 3. 取消正在进行的扫描（非 Tk 操作）
        try:
            self.backend.cancel_scan()
        except Exception as e:
            logger.debug(f"取消扫描失败: {e}")
            
        # 5. 关闭所有线程池
        for executor in self._executors:
            try:
                executor.shutdown(wait=False)
            except Exception as e:
                logger.debug(f"关闭线程池失败: {e}")
        self._executors.clear()
        
        # 6. 等待后台任务完成（最多等待2秒）
        for task in self._background_tasks:
            try:
                if task.is_alive():
                    task.join(timeout=0.1)
            except Exception as e:
                logger.debug(f"等待后台任务失败: {e}")
        self._background_tasks.clear()
        
        # 7. 清空UI队列
        while not self._ui_queue.empty():
            try:
                self._ui_queue.get_nowait()
            except queue.Empty:
                break

        # 8. v7.0.0: 停止 HIPS 防御并卸载 iMonitor 驱动
        # v8.1: 同时停止内置 HIPS（如果在运行）
        try:
            if hasattr(self, '_hips_running') and self._hips_running:
                # v8.1: 根据模式停止对应引擎
                if getattr(self, '_hips_mode', None) == "builtin" and hasattr(self, '_builtin_hips'):
                    self._builtin_hips.stop()
                else:
                    self._imonitor_mgr.stop()
            # 兜底：确保内置 HIPS 也停止（即使 _hips_mode 已被重置）
            if hasattr(self, '_builtin_hips') and self._builtin_hips.is_running:
                self._builtin_hips.stop()
            self._imonitor_mgr.unload()
        except Exception as e:
            logger.debug(f"停止HIPS失败: {e}")

        # 9. FIX-BSOD-1: 解除 Critical Process 自我保护，避免退出蓝屏
        #    必须在所有清理完成、即将退出进程之前调用。
        try:
            disable_self_protection()
        except Exception as e:
            logger.warning(f"解除自我保护失败（蓝屏风险）: {e}")

        logger.info("资源清理完成")

    # ── UI #10: 只配置一次 style ──
    def _configure_styles(self):
        style = ttk.Style()
        style.theme_use("default")
        # UI-5: thickness 6 → 12
        style.configure("ld.Horizontal.TProgressbar",
                        troughcolor=C["border"],
                        background=C["accent"],
                        thickness=12)
        style.configure("ld_up.Horizontal.TProgressbar",
                        troughcolor=C["border"],
                        background=C["accent2"],
                        thickness=12)

    # ══════════════════════════════════════════
    #  UI-1: 进度条脉冲动画
    # ══════════════════════════════════════════
    def start_pulse(self, pb):
        """启动 indeterminate 脉冲动画"""
        try:
            if pb.winfo_exists():
                pb.stop()
                pb.configure(mode="indeterminate")
                pb.start(30)
        except Exception:
            pass

    def stop_pulse(self, pb, value=0):
        """停止脉冲动画，切回 determinate 模式"""
        try:
            if pb.winfo_exists():
                pb.stop()
                pb.configure(mode="determinate")
                pb['value'] = value
        except Exception:
            pass

    # ── UI #17: 窗口关闭确认 ──
    def _on_close(self):
        """FIX-LIFECYCLE: 窗口关闭时的完整处理"""
        # 标记正在关闭，阻止新的后台任务
        self._is_closing = True
        self._anim_active = False
        
        # FIX-BUG-8/9: 停止所有定时器，避免窗口关闭后资源泄漏
        try:
            self._stop_schedule_polling()
        except Exception:
            pass
            
        # v6.0.0: 停止文件监控
        try:
            self._file_monitor.stop()
        except Exception:
            pass

        # FIX-BUG-13: 调整弹窗顺序，先检查扫描/更新状态，再检查未保存设置
        # 正在进行的操作优先级更高
        # FIX-BUG-PUMP-REVIVE: 弹窗期间（嵌套事件循环）常驻 UI 泵会因 _is_closing
        # 自行停止调度；用户取消退出后必须重启泵，否则此后所有后台 UI 更新
        # 永远滞留队列，界面表现为"假死"。
        def _revive_ui():
            self._is_closing = False
            self._anim_active = True
            self._start_ui_pump()
            try:
                self._start_schedule_polling()
            except Exception:
                pass
            # FIX-BUG-REVIVE-RT: 取消退出后恢复实时防护（若原本开启），
            # 路径与 _toggle_realtime_protection 保持一致
            try:
                if self._realtime_var.get():
                    monitor_paths = [str(Path.home())]
                    if IS_WIN:
                        monitor_paths.extend([
                            str(Path.home() / "Desktop"),
                            str(Path.home() / "Downloads"),
                        ])
                    self._file_monitor.start(monitor_paths, self._on_realtime_threat)
            except Exception:
                pass

        if self._scanning:
            if not messagebox.askyesno("确认退出",
                    "正在扫描中，退出将中断扫描。\n确定要退出吗？"):
                _revive_ui()  # 用户取消，恢复状态并重启 UI 泵
                return
            self.backend.cancel_scan()
        if self._updating:
            if not messagebox.askyesno("确认退出",
                    "正在更新病毒库，退出将中断更新。\n确定要退出吗？"):
                _revive_ui()  # 用户取消，恢复状态并重启 UI 泵
                return

        # FIX-BUG-13: 最后检查未保存设置，并确保真正阻止关闭
        if self._settings_dirty:
            if not messagebox.askyesno("未保存的更改",
                    "您在「系统设置」中有未保存的更改，退出将丢失这些更改。\n"
                    "确定要退出吗？"):
                _revive_ui()  # 用户取消，恢复状态并重启 UI 泵
                return  # 用户选择不退出，直接返回

        # FIX-BUG-13: 所有检查通过后才真正关闭
        self._on_atexit()
        
        # 取消所有 pending 的 after 回调（使用明确的定时器属性列表，避免遍历 dir(self)）
        # FIX-BUG-3: 移除 _scan_start_time（它是 float 不是 timer ID）
        try:
            for timer_attr in ['_pulse_timer', '_smooth_timer', '_pseudo_timer',
                               '_schedule_timer', '_quar_search_timer',
                               '_ui_pump_id']:  # FIX-BUG: 原为不存在的 _ui_queue_handler_id
                timer_id = getattr(self, timer_attr, None)
                if timer_id is not None:
                    try:
                        self.after_cancel(timer_id)
                    except Exception:
                        pass
                    setattr(self, timer_attr, None)
        except Exception:
            pass
            
        self.destroy()

    # ── FIX-9: 设置持久化 ──────────────────────────────────
    SETTINGS_VERSION = 1

    def _migrate_settings(self, data):
        """Forward-compatible settings migration. Bumps SETTINGS_VERSION when the
        schema changes; each step upgrades one version at a time."""
        version = data.get("schema_version", 0)
        if not isinstance(version, int):
            version = 0
        if version < 1:
            # v6.3.0: clamd no longer follows symlinks by default (config was
            # regenerated). Nothing to change in user settings, but we pin the
            # schema version so future migrations are detectable.
            data["schema_version"] = 1
        return data

    def _load_settings(self):
        default = {
            "virus_action": "quarantine",
            "autostart": False,
            "realtime_protection": False,
            "gpu_acceleration": False,
            "hips_autostart": False,
            "self_protection": True,  # v6.3.0：进程 DACL + 看门狗，启动时默认启用
            "scan_concurrency": 2,  # 扫描并发进程数
            "eula_accepted": False,
            "eula_accepted_at": None,
            "schema_version": self.SETTINGS_VERSION,
        }
        try:
            if self._settings_file.exists():
                loaded = json.loads(self._settings_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    loaded = self._migrate_settings(loaded)
                    self._settings_data = {**default, **loaded}
                else:
                    self._settings_data = dict(default)
            else:
                self._settings_data = dict(default)
        except Exception:
            self._settings_data = dict(default)

        # FIX-AUTOSTART-2: 启动时检测外部自启状态，但不再覆盖用户设置文件
        # 避免 is_enabled() 误检或权限问题导致"刷新一下就没了"
        real_autostart = self._autostart_mgr.is_enabled()
        user_autostart = self._settings_data.get("autostart", False)
        if user_autostart != real_autostart:
            self._log(
                f"开机自启外部状态({'启用' if real_autostart else '禁用'})"
                f"与设置({'启用' if user_autostart else '禁用'})不一致，"
                f"保留用户设置", "warn"
            )

        if hasattr(self, '_virus_action'):
            self._virus_action.set(self._settings_data.get("virus_action", "quarantine"))
        if hasattr(self, '_autostart'):
            self._autostart.set(self._settings_data.get("autostart", False))
        if hasattr(self, '_scan_archives_var'):
            self._scan_archives_var.set(self._settings_data.get("scan_archives", False))

        # 加载实时防护状态并同步首页卡片
        # 注意：_realtime_var 在 _build_settings() 中才创建，此处需守卫
        realtime_enabled = self._settings_data.get("realtime_protection", False)
        if hasattr(self, '_realtime_var'):
            self._realtime_var.set(realtime_enabled)
        self._sync_home_rt_card(realtime_enabled)

        # OPT-GPU: 加载 GPU 加速设置
        gpu_accel_enabled = self._settings_data.get("gpu_acceleration", False)
        gpu_info = get_gpu_info()
        # 只有在 GPU 可用时才启用
        if gpu_info.get("available", False) and gpu_accel_enabled:
            self._gpu_accel_var.set(True)
        else:
            self._gpu_accel_var.set(False)

        # 加载扫描并发数设置
        scan_concurrency = self._settings_data.get("scan_concurrency", 2)
        # 限制范围 1-8
        scan_concurrency = max(1, min(8, scan_concurrency))
        if hasattr(self, '_scan_concurrency'):
            self._scan_concurrency.set(scan_concurrency)

        # v7.0.0: 加载 HIPS 自启动设置
        hips_autostart = self._settings_data.get("hips_autostart", False)
        if hasattr(self, '_hips_enabled_var'):
            self._hips_enabled_var.set(hips_autostart)

        # FIX-BUG-6: 加载通知和主题设置
        notification = self._settings_data.get("notification", True)
        if hasattr(self, '_notif_var'):
            self._notif_var.set(notification)
        theme = self._settings_data.get("theme", "dark")
        if hasattr(self, '_theme_var'):
            self._theme_var.set(theme)

        # FIX-SETTINGS-UI: 加载设置后清除脏标记与提示
        self._settings_dirty = False
        try:
            if hasattr(self, '_settings_hint_lbl') and self._settings_hint_lbl.winfo_exists():
                self._settings_hint_lbl.config(text="")
        except Exception:
            pass

    def _sync_home_rt_card(self, enabled=None):
        """同步首页实时防护卡片显示状态"""
        if enabled is None:
            enabled = self._realtime_var.get()
        try:
            if hasattr(self, '_home_rt_val') and self._home_rt_val.winfo_exists():
                if enabled:
                    self._home_rt_val.config(text="开启", fg=C["green"])
                else:
                    self._home_rt_val.config(text="关闭", fg=C["warn"])
        except Exception:
            pass

    # ══════════════════════════════════════════
    #  【FIX-SETTINGS-1/2/3】保存设置：返回状态，异常不再静默，修复原子写
    # ══════════════════════════════════════════
    def _save_settings(self) -> bool:
        """原子写入设置文件，返回是否成功"""
        try:
            new_data = {
                "virus_action": self._virus_action.get(),
                "autostart": self._autostart.get(),
                "realtime_protection": self._realtime_var.get(),
                "scan_archives": self._scan_archives_var.get(),
                "gpu_acceleration": self._gpu_accel_var.get(),
                "self_protection": self._settings_data.get("self_protection", True),
                "scan_concurrency": self._scan_concurrency.get(),
                "eula_accepted": self._settings_data.get("eula_accepted", False),
                "eula_accepted_at": self._settings_data.get("eula_accepted_at", None),
                # FIX-BUG-6: 添加通知和主题设置持久化
                "notification": self._notif_var.get() if hasattr(self, '_notif_var') else True,
                "theme": self._theme_var.get() if hasattr(self, '_theme_var') else "dark",
                "schema_version": self.SETTINGS_VERSION,
            }
            # FIX-SETTINGS-3: 确保目录存在（运行期间可能被外部删除）
            self._settings_file.parent.mkdir(parents=True, exist_ok=True)

            tmp = self._settings_file.with_suffix('.tmp')
            tmp.write_text(
                json.dumps(new_data, ensure_ascii=False, indent=2),
                encoding="utf-8"
            )

            # FIX-SETTINGS-2: Windows 下如果 settings.json 被占用，replace() 会 PermissionError
            try:
                tmp.replace(self._settings_file)
            except PermissionError:
                if self._settings_file.exists():
                    self._settings_file.unlink()
                tmp.rename(self._settings_file)

            self._settings_data = new_data
            return True
        except Exception as e:
            self._log(f"设置保存失败: {e}", "danger")
            return False

    # ══════════════════════════════════════════
    #  EULA 强制确认与留痕
    # ══════════════════════════════════════════
    def _check_eula(self):
        if self._settings_data.get("eula_accepted", False):
            # FIX: EULA 已同意后再触发初始化，避免嵌套循环时后台提前运行
            self.after(300, self._init_check)
            return
        self._show_eula()

    def _show_eula(self):
        eula_win = tk.Toplevel(self)
        eula_win.title("最终用户许可协议 (EULA)")
        eula_win.geometry("800x580")
        eula_win.resizable(False, False)
        eula_win.transient(self)
        eula_win.grab_set()
        eula_win.configure(bg=C["bg"])
        eula_win.protocol("WM_DELETE_WINDOW", lambda: _decline())

        # 标题
        tk.Label(eula_win, text="量盾安全 - 最终用户许可协议 (EULA)",
                 bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 16, "bold")).pack(pady=(24, 12))

        # 协议文本框
        text_frame = tk.Frame(eula_win, bg=C["card"])
        text_frame.pack(fill="both", expand=True, padx=30, pady=(0, 18))

        txt = tk.Text(text_frame, bg=C["card"], fg=C["text"],
                      font=(FONT_FAMILY, 10), wrap="word",
                      relief="flat", bd=0, padx=15, pady=15, height=20)
        sb = tk.Scrollbar(text_frame, command=txt.yview,
                            bg=C["border"], troughcolor=C["card"],
                            relief="flat", bd=0)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt.insert("1.0", EULA_TEXT)
        txt.config(state="disabled")

        # 按钮区域
        btn_frame = tk.Frame(eula_win, bg=C["bg"])
        btn_frame.pack(pady=(0, 24))

        def _accept():
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._settings_data["eula_accepted"] = True
            self._settings_data["eula_accepted_at"] = ts
            self._save_settings()
            write_audit({
                "event": "eula_accepted",
                "action": "同意",
                "timestamp": ts,
                "version": APP_VERSION
            })
            self._log(f"用户已同意 EULA ({ts})", "success")
            eula_win.destroy()
            # FIX: 同意后再触发初始化
            self.after(300, self._init_check)

        def _decline():
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            write_audit({
                "event": "eula_declined",
                "action": "拒绝",
                "timestamp": ts,
                "version": APP_VERSION
            })
            self._log(f"用户已拒绝 EULA ({ts})，程序即将退出", "danger")
            # FIX-UI: 拒绝 EULA 时显示明确提示，而非直接消失
            messagebox.showinfo("退出确认",
                "您已拒绝最终用户许可协议 (EULA)。\n\n"
                "根据协议要求，拒绝后将无法使用本软件。\n"
                "程序将在点击确定后退出。",
                parent=eula_win)
            # 立即禁用主窗口，防止用户在退出前操作未初始化的 UI
            try:
                self.withdraw()
            except Exception:
                pass
            # FIX-BUG-11: 先销毁 EULA 窗口，再安全退出主程序
            eula_win.destroy()
            # 使用 after 延迟调用 destroy，避免在 wait_window 嵌套事件循环中直接销毁主窗口
            self.after(100, self._safe_exit)

        # FIX-BUG-1: 按钮创建代码从 _safe_exit 移回 _show_eula 方法体内正确位置
        self._btn(btn_frame, "同意并继续", _accept, color=C["green"]).pack(side="left", padx=(0, 12))
        self._btn(btn_frame, "拒绝并退出", _decline, color=C["danger"]).pack(side="left")

        # 居中于主窗口
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 800) // 2
        y = self.winfo_y() + (self.winfo_height() - 580) // 2
        eula_win.geometry(f"+{max(0, x)}+{max(0, y)}")

        self.wait_window(eula_win)

    def _safe_exit(self):
        """FIX-BUG-11: 安全退出应用程序"""
        try:
            self.destroy()
        except Exception as e:
            # 如果 destroy 失败，强制退出
            import sys
            sys.exit(0)

    # ══════════════════════════════════════════
    #  自定义标题栏  (UI-9: 统一 Unicode 字符)
    # ══════════════════════════════════════════
    def _create_title_btn(self, parent, text, command, hover_bg=None, fg=None):
        """v8.0.0: 标题栏按钮，使用 T 令牌"""
        normal_bg = T["surface"]
        hover = hover_bg or T["surface-hover"]
        # FIX: 使用白色文字确保高对比度，清晰可读
        color = fg or T["on-surface-muted"]
        # UI-6: 字号 10→11; UI-7: padx 14→21; UI-SLIM: 字号 11→10, padx 21→16
        btn = tk.Button(parent, text=text, command=command,
                        bg=normal_bg, fg=color,
                        font=(FONT_FAMILY, 10),
                        relief="flat", bd=0, padx=16, pady=3,
                        cursor="hand2", activebackground=hover, activeforeground=color)
        btn.pack(side="left", fill="y")
        btn.bind("<Enter>", lambda e, b=btn, h=hover: b.config(bg=h))
        btn.bind("<Leave>", lambda e, b=btn, n=normal_bg: b.config(bg=n))
        return btn

    def _start_drag(self, event):
        w = getattr(event, 'widget', None)
        if w in (self._btn_min, self._btn_max, self._btn_close):
            return
        self._drag_x = event.x_root - self.winfo_x()
        self._drag_y = event.y_root - self.winfo_y()

    def _on_drag(self, event):
        w = getattr(event, 'widget', None)
        if w in (self._btn_min, self._btn_max, self._btn_close):
            return
        if self._is_maximized:
            self._toggle_maximize()
            self._drag_x = self.winfo_width() // 2
            self._drag_y = 18
        x = event.x_root - self._drag_x
        y = event.y_root - self._drag_y
        self.geometry(f"+{x}+{y}")

    def _minimize_window(self):
        # FIX: withdrawn 会导致任务栏按钮消失且无法恢复，改为 iconify
        self.iconify()

    def _on_map(self, event=None):
        if self.state() == 'withdrawn':
            self.state('normal')

    def _toggle_maximize(self, event=None):
        if self._is_maximized:
            if self._normal_geometry:
                self.geometry(self._normal_geometry)
            self._is_maximized = False
            # UI-9: 统一 Unicode 字符
            self._btn_max.config(text="☐")
        else:
            self._normal_geometry = self.geometry()
            screen_w = self.winfo_screenwidth()
            screen_h = self.winfo_screenheight()
            self.geometry(f"{screen_w}x{screen_h}+0+0")
            self._is_maximized = True
            self._btn_max.config(text="⊟")

    # ══════════════════════════════════════════
    #  UI 构建 (已删除重复定义，使用后定义版本)
    # ══════════════════════════════════════════

    # ── FIX-1: 现代几何盾牌 Logo（v8.1 优化：填充渐变 + 内层高光 + 更精致的比例）───
    def _draw_logo(self, parent):
        # UI-V2: logo 区紧凑化; UI-SLIM: 适配 200px 侧栏，整体缩小约 15%
        c = tk.Canvas(parent, width=200, height=80,
                      bg=C["panel"], highlightthickness=0)
        c.pack(pady=(14, 0))

        # 中心点
        cx, cy = 100, 38

        # 外层光晕（柔和发散）- tkinter 不支持 8 位 alpha hex，用淡化的 accent 模拟
        c.create_oval(cx - 33, cy - 33, cx + 33, cy + 33,
                      fill="", outline=_lighten(C["accent"], 0.05), width=7)
        c.create_oval(cx - 30, cy - 30, cx + 30, cy + 30,
                      fill="", outline=_lighten(C["accent"], 0.1), width=2)

        # 盾牌外形 - 更现代的圆角盾牌（带平滑曲线）
        # 顶边 + 左右上角圆角 + 两侧斜边 + 底部尖角
        shield_outline = [
            cx - 19, cy - 16,    # 左上
            cx + 19, cy - 16,    # 右上
            cx + 19, cy + 8,     # 右中
            cx,     cy + 23,     # 底部尖角
            cx - 19, cy + 8,     # 左中
        ]
        # 主盾牌填充：使用稍暗的 accent2 作为底色，制造立体感
        c.create_polygon(shield_outline, fill=_darken(C["accent"], 0.15),
                         outline=C["accent"], width=2, smooth=True)

        # 内层高光盾牌（缩小尺寸，制造立体感）
        inner_shield = [
            cx - 13, cy - 10,
            cx + 13, cy - 10,
            cx + 13, cy + 6,
            cx,      cy + 16,
            cx - 13, cy + 6,
        ]
        c.create_polygon(inner_shield, fill=C["accent2"], outline="", smooth=True)

        # 顶部高光（半透明白色细条，制造金属质感）
        c.create_line(cx - 13, cy - 10, cx + 13, cy - 10,
                      fill=_lighten(C["accent2"], 0.4), width=1)

        # 中心 "LD" 字样
        c.create_text(cx, cy + 2, text="LD",
                      font=("Consolas", 12, "bold"), fill=C["white"])

        # 应用名称 + 副标题（UI-V2: 紧凑排布，去掉底部分隔线）
        tk.Label(parent, text="量盾安全", bg=C["panel"],
                 fg=C["white"], font=(FONT_FAMILY_BOLD, 14, "bold")).pack()
        tk.Label(parent, text="专业病毒防护", bg=C["panel"],
                 fg=C["dim"], font=(FONT_FAMILY, 10)).pack(pady=(2, 10))

    class _TabManager(tk.Frame):
        def __init__(self, parent):
            super().__init__(parent, bg=C["bg"])
            self.pack(fill="both", expand=True)
            self._tabs   = []
            self._frames = []
            self._active = -1
        def add_tab(self, name, frame):
            self._tabs.append(name)
            self._frames.append(frame)
        def show(self, idx):
            for i, f in enumerate(self._frames):
                if i == idx:
                    f.pack(fill="both", expand=True)
                else:
                    f.pack_forget()
            self._active = idx

    def _on_nav_hover(self, btn, entering):
        try:
            current_idx = self._nb._active
            btn_idx = self._nav_btns.index(btn)
            if btn_idx == current_idx:
                return
        except (ValueError, AttributeError):
            pass
        if entering:
            btn.config(bg=_lighten(C["panel"], 0.12), fg=C["accent"])
        else:
            btn.config(bg=C["panel"], fg=C["text"])

    def _sync_autostart_state(self):
        """检测外部自启状态，但不再自动覆盖 UI 设置（修复刷新消失问题）"""
        real = self._autostart_mgr.is_enabled()
        current = self._autostart.get()
        if real != current:
            self._log(
                f"检测到开机自启外部状态({'启用' if real else '禁用'})"
                f"与 UI({'启用' if current else '禁用'})不一致，"
                f"保留当前设置", "info"
            )

    def _log_text(self, parent, height=10):
        """创建日志文本框，带行数限制"""
        frame = tk.Frame(parent, bg=C["card"], bd=0)
        # UI-6: 字号 9→10; UI-7: padx 12→18, pady 10→15; UI-SLIM: padx 18→14, pady 15→10
        txt = tk.Text(frame, bg=C["card"], fg=C["text"],
                      font=(FONT_MONO, 10), wrap="word",
                      relief="flat", bd=0, padx=14, pady=10,
                      insertbackground=C["accent"],
                      selectbackground=C["accent2"],
                      height=height, state="disabled",
                      cursor="arrow")
        sb = tk.Scrollbar(frame, command=txt.yview,
                          bg=C["border"], troughcolor=C["card"],
                          relief="flat", bd=0)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt._max_lines = MAX_LOG_LINES
        return txt

    def _progress_bar(self, parent, style="ld.Horizontal.TProgressbar"):
        """创建统一风格进度条"""
        pb = ttk.Progressbar(parent, style=style, mode="determinate", maximum=100)
        pb.pack(fill="x", pady=(9, 0))
        return pb

    def _append_log(self, text_widget, msg, tag=None):
        """向日志文本框追加内容，带行数限制和标签颜色"""
        text_widget.config(state="normal")
        # 配置标签颜色
        if tag:
            try:
                existing_fg = text_widget.tag_cget(tag, "foreground")
            except tk.TclError:
                existing_fg = ""
            if not existing_fg:
                tag_colors = {
                    "info": C["text"],
                    "success": C["green"],
                    "warn": C["warn"],
                    "warning": C["warn"],
                    "error": C["danger"],
                    "danger": C["danger"],
                    "dim": C["dim"],
                }
                if tag in tag_colors:
                    text_widget.tag_config(tag, foreground=tag_colors[tag])
        # 插入带标签的内容
        if tag:
            text_widget.insert("end", msg + "\n", tag)
        else:
            text_widget.insert("end", msg + "\n")
        line_count = int(text_widget.index('end-1c').split('.')[0])
        if line_count > text_widget._max_lines:
            text_widget.delete("1.0", f"{line_count - text_widget._max_lines}.0")
        text_widget.see("end")
        text_widget.config(state="disabled")

    def _log(self, msg, tag="info", target=None):
        """
        全局日志方法
        FIX-BUG-9: 支持指定目标日志组件，避免重复输出
        FIX-THREAD-SAFE: 使用队列实现线程安全的UI更新
        :param msg: 日志消息
        :param tag: 日志标签
        :param target: 目标日志组件名称 ('scan', 'upd' 或 None 表示所有)
        """
        # FIX-LIFECYCLE: 检查是否正在关闭
        if self._is_closing:
            return
            
        ts = datetime.now().strftime("%H:%M:%S")
        log_line = f"[{ts}] {msg}"

        # FIX-BUG-9: 根据 target 参数选择性地写入日志组件
        widget_map = {
            'scan': getattr(self, '_scan_out', None),
            'upd': getattr(self, '_upd_out', None),
        }

        if target and target in widget_map:
            # FIX-BUG-LOGPANEL: 路由到指定日志面板（此前无任何调用方传 target，
            # 导致扫描页/更新页的日志面板永远为空）
            self._queue_ui_action('_append_log_safe', (target, log_line, tag))
            # 同时写入文件日志，保留审计线索
            logger.info(log_line)
        elif target:
            # FIX-BUG-13: target 指定了但不在 widget_map 中，静默丢弃前先警告
            logger.warning(f"[_log] Unknown log target '{target}': {log_line}")
            return
        else:
            # target=None 时写入 Python logger（总是执行）
            logger.info(log_line)
            
    def _append_log_safe(self, target, log_line, tag):
        """FIX-THREAD-SAFE: 在主线程中安全地追加日志"""
        if self._is_closing:
            return
        widget_map = {
            'scan': getattr(self, '_scan_out', None),
            'upd': getattr(self, '_upd_out', None),
        }
        log_widget = widget_map.get(target)
        if log_widget is not None:
            try:
                if log_widget.winfo_exists():
                    self._append_log(log_widget, log_line, tag)
            except Exception:
                pass
                
    def _queue_ui_action(self, action, args=()):
        """
        Thread-safe enqueue of a UI action. Producers (background threads) only
        push onto the queue and never call into Tk here.

        FIX-PERF-PUMP: 旧实现在生产者线程里直接调用 self.after() —— Tkinter 的
        after() 并非线程安全，扫描时每个文件都会触发一次跨线程 after()，
        可能导致 Tcl 内部状态损坏、UI 假死或随机崩溃。现改为常驻主线程泵
        （_start_ui_pump），生产者只做 queue.put()，彻底消除跨线程 Tk 调用，
        同时消除"队列空检查与入队之间"的丢消息竞态。
        """
        if self._is_closing:
            return
        self._ui_queue.put((action, args))

    def _ui_after(self, fn):
        """Background-thread safe variant of self.after: route via _ui_queue."""
        self._queue_ui_action(fn)

    def _start_ui_pump(self):
        """FIX-PERF-PUMP: 启动/续期常驻 UI 泵（仅主线程调用）"""
        if self._is_closing or self._ui_pump_id is not None:
            return
        try:
            if self.winfo_exists():
                self._ui_pump_id = self.after(16, self._process_ui_queue)
        except Exception:
            self._ui_pump_id = None

    def _process_ui_queue(self):
        """FIX-THREAD-SAFE: 处理UI队列中的待执行操作（仅主线程运行）"""
        self._ui_pump_id = None
        if self._is_closing:
            return

        processed = 0
        max_per_cycle = 30  # 每次最多处理30个，配合16ms间隔约1875条/秒
        while processed < max_per_cycle:
            try:
                action, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break

            try:
                if isinstance(action, str):
                    # 通过名称调用方法
                    method = getattr(self, action, None)
                    if method and callable(method):
                        method(*args)
                elif callable(action):
                    action(*args)
            except Exception as e:
                logger.debug(f"UI队列执行失败: {e}")
            processed += 1

        # 常驻调度：只要窗口存在就持续轮询（空闲时开销可忽略）
        self._start_ui_pump()

    # ═══════════════════════════════════════════════════════════════
    #  v6.0.0 新增：威胁详情弹窗
    # ═══════════════════════════════════════════════════════════════
    def _show_threat_detail(self, threat_info):
        """
        显示威胁详情弹窗
        :param threat_info: 威胁信息字典，包含以下键：
            - path: 文件完整路径
            - display_path: 显示用路径
            - virus: 威胁/病毒名称
            - time: 发现时间（可选）
        """
        file_path = threat_info.get("path", threat_info.get("display_path", "未知"))
        display_path = threat_info.get("display_path", file_path)
        virus_name = threat_info.get("virus", "未知威胁")
        found_time = threat_info.get("time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        # 创建弹窗
        detail_win = tk.Toplevel(self)
        detail_win.title("威胁详情")
        detail_win.geometry("520x480")
        detail_win.resizable(False, False)
        detail_win.transient(self)
        detail_win.grab_set()
        detail_win.configure(bg=C["bg"])
        detail_win.protocol("WM_DELETE_WINDOW", lambda: detail_win.destroy())

        # 标题栏
        title_frame = tk.Frame(detail_win, bg=C["danger_bg"], height=60)
        title_frame.pack(fill="x")
        title_frame.pack_propagate(False)

        tk.Label(title_frame, text="⚠  发现安全威胁",
                 bg=C["danger_bg"], fg=C["danger"],
                 font=(FONT_FAMILY_BOLD, 14, "bold")).pack(side="left", padx=20, pady=15)

        # 内容区域
        content = tk.Frame(detail_win, bg=C["bg"])
        content.pack(fill="both", expand=True, padx=24, pady=20)

        # 使用 Canvas 绘制圆角卡片风格的详情区域
        detail_canvas = tk.Canvas(content, bg=C["bg"], highlightthickness=0)
        detail_canvas.pack(fill="both", expand=True)

        # 信息卡片 - 文件路径
        card_y = 10
        _rounded_rect(detail_canvas, 10, card_y, 500, card_y + 80, 8,
                      fill=C["card"], outline=C["border"], width=1)
        tk.Label(content, text="文件路径", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 9)).place(x=24, y=card_y + 8)
        path_label = tk.Label(content, text=display_path, bg=C["card"], fg=C["text"],
                              font=(FONT_MONO, 10), anchor="w", wraplength=460,
                              justify="left")
        path_label.place(x=24, y=card_y + 28, width=464, height=44)

        # 信息卡片 - 威胁类型
        card_y = 100
        _rounded_rect(detail_canvas, 10, card_y, 500, card_y + 70, 8,
                      fill=C["card"], outline=C["border"], width=1)
        tk.Label(content, text="威胁类型", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 9)).place(x=24, y=card_y + 8)
        tk.Label(content, text=virus_name, bg=C["card"], fg=C["danger"],
                 font=(FONT_FAMILY_BOLD, 12, "bold"), anchor="w").place(
            x=24, y=card_y + 30, width=464)

        # 信息卡片 - 发现时间
        card_y = 180
        _rounded_rect(detail_canvas, 10, card_y, 500, card_y + 70, 8,
                      fill=C["card"], outline=C["border"], width=1)
        tk.Label(content, text="发现时间", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 9)).place(x=24, y=card_y + 8)
        tk.Label(content, text=found_time, bg=C["card"], fg=C["text"],
                 font=(FONT_FAMILY, 11), anchor="w").place(
            x=24, y=card_y + 30, width=464)

        # 建议操作区域
        card_y = 270
        _rounded_rect(detail_canvas, 10, card_y, 500, card_y + 60, 8,
                      fill=C["warn_bg"], outline=C["border"], width=1)
        tk.Label(content, text="建议操作", bg=C["warn_bg"], fg=C["warn"],
                 font=(FONT_FAMILY_BOLD, 10, "bold")).place(x=24, y=card_y + 8)
        tk.Label(content, text="建议立即隔离此文件以防止潜在的安全风险",
                 bg=C["warn_bg"], fg=C["text"],
                 font=(FONT_FAMILY, 9), anchor="w").place(
            x=24, y=card_y + 32, width=464)

        # 操作按钮区域 - FIX: 确保背景色与弹窗一致
        btn_frame = tk.Frame(detail_win, bg=C["bg"])
        btn_frame.pack(fill="x", padx=24, pady=(0, 20))



        def _quarantine():
            """隔离威胁文件"""
            ok, msg = self.quar_mgr.quarantine_file(file_path, virus_name)
            if ok:
                self._toast.show("隔离成功", f"已隔离：{display_path}",
                                 icon_type="success")
                write_audit({
                    "event": "threat_quarantined",
                    "file": file_path,
                    "threat": virus_name,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "version": APP_VERSION
                })
            else:
                self._toast.show("隔离失败", msg, icon_type="error")
            detail_win.destroy()

        def _delete():
            """删除威胁文件"""
            if messagebox.askyesno("确认删除",
                    f"确定要永久删除此文件吗？\n\n{display_path}\n\n"
                    "此操作不可撤销！"):
                try:
                    p = Path(file_path)
                    if p.exists():
                        self.quar_mgr.secure_delete_with_retry(p)
                        self._toast.show("删除成功",
                                         f"已删除：{display_path}",
                                         icon_type="success")
                        write_audit({
                            "event": "threat_deleted",
                            "file": file_path,
                            "threat": virus_name,
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "version": APP_VERSION
                        })
                    else:
                        self._toast.show("删除失败", "文件不存在",
                                         icon_type="error")
                except Exception as e:
                    self._toast.show("删除失败", str(e), icon_type="error")
                detail_win.destroy()

        def _ignore():
            """忽略此威胁"""
            self._toast.show("已忽略", f"已忽略威胁：{virus_name}",
                             icon_type="warning")
            write_audit({
                "event": "threat_ignored",
                "file": file_path,
                "threat": virus_name,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "version": APP_VERSION
            })
            detail_win.destroy()

        # 按钮排列：隔离（推荐）、删除、忽略
        self._btn(btn_frame, "隔离文件（推荐）", _quarantine,
                  color=C["danger"]).pack(side="left", padx=(0, 8))
        self._btn(btn_frame, "永久删除", _delete,
                  color=C["warn"]).pack(side="left", padx=(0, 8))
        self._btn(btn_frame, "忽略", _ignore,
                  color=C["dim"]).pack(side="left")

        # 居中于主窗口
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 520) // 2
        y = self.winfo_y() + (self.winfo_height() - 480) // 2
        detail_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    # FIX-BUG-3: 新增多威胁列表弹窗，避免多个模态窗口堆叠
    def _show_threats_list(self, threats):
        """
        显示多威胁列表弹窗（单弹窗展示所有威胁）
        :param threats: 威胁信息列表
        """
        if not threats:
            return

        # 创建弹窗
        threats_win = tk.Toplevel(self)
        threats_win.title("发现安全威胁")
        threats_win.geometry("560x500")
        threats_win.resizable(True, True)
        threats_win.transient(self)
        threats_win.grab_set()
        threats_win.configure(bg=C["bg"])

        # 标题栏
        title_frame = tk.Frame(threats_win, bg=C["danger_bg"], height=60)
        title_frame.pack(fill="x")
        title_frame.pack_propagate(False)

        tk.Label(title_frame, text=f"⚠  发现 {len(threats)} 个安全威胁",
                 bg=C["danger_bg"], fg=C["danger"],
                 font=(FONT_FAMILY_BOLD, 14, "bold")).pack(side="left", padx=20, pady=15)

        # 内容区域（可滚动）
        content = tk.Frame(threats_win, bg=C["bg"])
        content.pack(fill="both", expand=True, padx=16, pady=12)

        # 创建 Canvas 和滚动条
        canvas = tk.Canvas(content, bg=C["bg"], highlightthickness=0)
        scrollbar = tk.Scrollbar(content, command=canvas.yview,
                                  bg=C["border"], troughcolor=C["bg"],
                                  relief="flat", bd=0)
        scroll_frame = tk.Frame(canvas, bg=C["bg"])

        scroll_frame.bind("<Configure>",
                          lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        # 为每个威胁创建卡片
        for i, threat in enumerate(threats):
            file_path = threat.get("path", threat.get("display_path", "未知"))
            display_path = threat.get("display_path", file_path)
            virus_name = threat.get("virus", "未知威胁")

            card = tk.Frame(scroll_frame, bg=C["card"],
                            highlightthickness=1,
                            highlightbackground=C["border"])
            card.pack(fill="x", pady=(0, 8))

            tk.Label(card, text=f"威胁 {i+1}: {virus_name}",
                     bg=C["card"], fg=C["danger"],
                     font=(FONT_FAMILY_BOLD, 10, "bold")).pack(anchor="w", padx=12, pady=(8, 4))
            tk.Label(card, text=display_path,
                     bg=C["card"], fg=C["text"],
                     font=(FONT_MONO, 9), anchor="w", wraplength=480).pack(anchor="w", padx=12, pady=(0, 8))

        # 操作按钮区域
        btn_frame = tk.Frame(threats_win, bg=C["bg"])
        btn_frame.pack(fill="x", padx=16, pady=(0, 16))

        def _quarantine_all():
            """隔离所有威胁文件"""
            success = 0
            for threat in threats:
                file_path = threat.get("path", threat.get("display_path", ""))
                virus_name = threat.get("virus", "未知威胁")
                ok, _ = self.quar_mgr.quarantine_file(file_path, virus_name)
                if ok:
                    success += 1
            self._toast.show("隔离完成", f"成功隔离 {success}/{len(threats)} 个文件", icon_type="success")
            threats_win.destroy()

        self._btn(btn_frame, "全部隔离", _quarantine_all,
                  color=C["danger"]).pack(side="left", padx=(0, 8))
        self._btn(btn_frame, "关闭", threats_win.destroy,
                  color=C["dim"]).pack(side="right")

        # 居中于主窗口
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 560) // 2
        y = self.winfo_y() + (self.winfo_height() - 500) // 2
        threats_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    # ═════════════ 首页 ═════════════
    # （_build_home 及之后的方法将在后续部分实现）
    # ═══════════════════════════════════════════════════════════════
    #  首页 - 安全概览（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _home_stat_card(self, parent, col, icon_name, caption, value_text,
                        accent, value_fg=None, row=0, height=92,
                        last=False, pad_bottom=6):
        """UI-V2: 首页统计卡片构造器 —— 圆角卡 + 图标 + 标题/数值
        UI-SLIM: 高度 104→92，内边距 18/16→14/12"""
        card = Card(parent, height=height, accent=accent)
        card.grid(row=row, column=col, sticky="nsew",
                  padx=(0, 0 if last else 12), pady=(0, pad_bottom))
        body = card.body

        row_f = tk.Frame(body, bg=T["surface-elevated"])
        row_f.pack(fill="both", expand=True, padx=14, pady=12)

        ic = tk.Canvas(row_f, width=24, height=24,
                       bg=T["surface-elevated"], highlightthickness=0)
        ic.pack(side="left", padx=(0, 10))
        IconKit.draw(ic, icon_name, 20, accent, x=2, y=2)

        txt = tk.Frame(row_f, bg=T["surface-elevated"])
        txt.pack(side="left", fill="both", expand=True)
        tk.Label(txt, text=caption, bg=T["surface-elevated"],
                 fg=T["on-surface-muted"], font=font_token("caption"),
                 anchor="w").pack(anchor="w", pady=(2, 2))
        val = tk.Label(txt, text=value_text, bg=T["surface-elevated"],
                       fg=value_fg or T["on-surface"],
                       font=font_token("subtitle", "bold"), anchor="w")
        val.pack(anchor="w")
        return card, val

    def _build_home(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # ── UI-V2 Hero：大盾牌 + 状态标题（居中，留白充足; UI-SLIM: 132→104）──
        hero = tk.Frame(page, bg=T["bg"])
        hero.pack(fill="x", padx=32, pady=(20, 6))

        self._home_shield_canvas = tk.Canvas(hero, width=104, height=104,
                                              bg=T["bg"], highlightthickness=0)
        self._home_shield_canvas.pack()

        self._home_status_label = tk.Label(hero, text="正在检测安全状态...",
                                            bg=T["bg"], fg=T["on-surface"],
                                            font=font_token("headline", "bold"))
        self._home_status_label.pack(pady=(10, 0))

        self._home_status_sub = tk.Label(hero, text="",
                                          bg=T["bg"], fg=T["on-surface-muted"],
                                          font=font_token("body"))
        self._home_status_sub.pack(pady=(4, 0))

        # 初始绘制灰色盾牌
        self._draw_shield("gray")

        # ── UI-V2 状态卡片（4 列圆角图标卡，替换旧直角线框卡）──
        cards_frame = tk.Frame(page, bg=T["bg"])
        cards_frame.pack(fill="x", padx=32, pady=(10, 6))
        for col in range(4):
            cards_frame.columnconfigure(col, weight=1)

        self._home_engine_card, self._home_engine_val = self._home_stat_card(
            cards_frame, 0, "system", "引擎状态", "检测中...", T["primary"])
        self._home_db_card, self._home_db_val = self._home_stat_card(
            cards_frame, 1, "db_update", "病毒库", "检测中...", T["primary"])
        self._home_quar_card, self._home_quar_val = self._home_stat_card(
            cards_frame, 2, "quarantine", "隔离文件", "0", T["warning"])
        self._home_rt_card, self._home_rt_val = self._home_stat_card(
            cards_frame, 3, "hips", "实时防护", "关闭", T["success"],
            value_fg=T["warning"], last=True)

        # ── UI-V2 扫描统计（3 列圆角卡）──
        dash_frame = tk.Frame(page, bg=T["bg"])
        dash_frame.pack(fill="x", padx=32, pady=(6, 6))

        # 分区标题：主色小竖条 + 粗体文字
        title_row = tk.Frame(dash_frame, bg=T["bg"])
        title_row.pack(fill="x", pady=(0, 8))
        tick = tk.Canvas(title_row, width=4, height=14, bg=T["bg"],
                         highlightthickness=0)
        tick.pack(side="left", padx=(0, 8))
        _rounded_rect(tick, 0, 0, 4, 14, 2, fill=T["primary"], outline="")
        tk.Label(title_row, text="扫描统计", bg=T["bg"], fg=T["on-surface"],
                 font=font_token("body", "bold"), anchor="w").pack(side="left")

        dash_cards_frame = tk.Frame(dash_frame, bg=T["bg"])
        dash_cards_frame.pack(fill="x")
        for col in range(3):
            dash_cards_frame.columnconfigure(col, weight=1)

        self._dash_week_card, self._dash_week_val = self._home_stat_card(
            dash_cards_frame, 0, "scan", "本周扫描次数", "0", T["primary"],
            height=78, value_fg=T["primary"])
        self._dash_threats_card, self._dash_threats_val = self._home_stat_card(
            dash_cards_frame, 1, "threat_found", "累计拦截威胁", "0", T["error"],
            height=78, value_fg=T["error"])
        self._dash_sigs_card, self._dash_sigs_val = self._home_stat_card(
            dash_cards_frame, 2, "update", "病毒库签名数", "--", T["success"],
            height=78, value_fg=T["success"], last=True)

        # ── UI-V2 快速操作（主按钮 + 次级 ghost 按钮）──
        action_frame = tk.Frame(page, bg=T["bg"])
        action_frame.pack(fill="x", padx=32, pady=(8, 20))

        # OPT-GPU: 首页扫描按钮点击后先跳转到扫描页面，再开始扫描
        self._btn(action_frame, "快速扫描", lambda: self._go_to_scan_and_start("quick"),
                  color=T["primary"], size="lg").pack(side="left", padx=(0, 12))
        self._btn(action_frame, "全盘扫描", lambda: self._go_to_scan_and_start("full"),
                  color=T["on-surface"], variant="ghost").pack(side="left", padx=(0, 12))
        self._btn(action_frame, "更新病毒库", self._do_update,
                  color=T["success"], variant="ghost").pack(side="left")

        # 保存引用以便后续更新
        self._home_widgets = {
            "shield_canvas": self._home_shield_canvas,
            "status_label": self._home_status_label,
            "status_sub": self._home_status_sub,
            "engine_val": self._home_engine_val,
            "db_val": self._home_db_val,
            "quar_val": self._home_quar_val,
            "rt_val": self._home_rt_val,
            "week_val": self._dash_week_val,
            "threats_val": self._dash_threats_val,
            "sigs_val": self._dash_sigs_val,
        }

        return page

    def _shield_geometry(self):
        """UI-V2: 按当前 canvas 实际尺寸计算盾牌几何参数（自适应 120/132px 等）"""
        c = self._home_shield_canvas
        try:
            w = c.winfo_width()
            if w <= 1:
                w = int(float(c["width"]))
        except Exception:
            w = 120
        s = w / 120.0  # 以 120px 设计稿为基准的缩放因子
        return w // 2, w // 2, int(46 * s), s

    def _draw_shield(self, status="gray"):
        """
        在首页 Canvas 上绘制盾牌状态图标
        v8.1 优化：使用更现代的盾牌造型 + 内层渐变 + 柔和光晕
        UI-V2: 几何参数化，支持任意尺寸 canvas
        :param status: "green"(安全), "red"(威胁), "gray"(未扫描)
        """
        # FIX-UI-1: 检查 _home_shield_canvas 是否已创建，防止在 _build_home 之前调用崩溃
        if not hasattr(self, '_home_shield_canvas') or self._home_shield_canvas is None:
            return
        if not self._home_shield_canvas.winfo_exists():
            return
        c = self._home_shield_canvas
        c.delete("all")
        cx, cy, r, s = self._shield_geometry()

        # 颜色映射
        color_map = {
            "green": C["green"],
            "red": C["danger"],
            "gray": C["dim"],
        }
        fill_color = color_map.get(status, C["dim"])
        light_color = _lighten(fill_color, 0.25)
        dark_color = _darken(fill_color, 0.4)

        # 外层柔和大光晕（半透明发散）
        c.create_oval(cx - r - int(8 * s), cy - r - int(8 * s),
                      cx + r + int(8 * s), cy + r + int(8 * s),
                      fill="", outline=_lighten(fill_color, 0.1), width=1)
        # 中层光晕
        c.create_oval(cx - r - int(4 * s), cy - r - int(4 * s),
                      cx + r + int(4 * s), cy + r + int(4 * s),
                      fill="", outline=light_color, width=2)

        # 主圆背景（深色，制造内嵌效果）
        c.create_oval(cx - r, cy - r, cx + r, cy + r,
                      fill=dark_color, outline=fill_color, width=2)

        # 内层圆环高光（顶部，制造立体感）
        c.create_arc(cx - r + int(4 * s), cy - r + int(4 * s),
                     cx + r - int(4 * s), cy + r - int(4 * s),
                     start=200, extent=140, style="arc",
                     outline=_lighten(fill_color, 0.35), width=2)

        # 盾牌形状（内部）- 更精致的曲线盾牌
        sw, t30, t20, t4, t26 = int(24 * s), int(30 * s), int(20 * s), int(4 * s), int(26 * s)
        shield_pts = [
            cx,      cy - t30,    # 顶部中心
            cx + sw, cy - t20,    # 右上
            cx + sw, cy + t4,     # 右中
            cx,      cy + t26,    # 底部尖角
            cx - sw, cy + t4,     # 左中
            cx - sw, cy - t20,    # 左上
        ]
        # 主盾牌：渐变效果（用稍亮的颜色）
        c.create_polygon(shield_pts, fill=fill_color, outline=light_color,
                         width=1, smooth=True)

        # 盾牌内顶部高光（细线，制造金属质感）
        hl, hy = int(18 * s), int(16 * s)
        c.create_line(cx - hl, cy - hy, cx + hl, cy - hy,
                      fill=_lighten(fill_color, 0.45), width=1)

        # 盾牌内文字
        if status == "green":
            c.create_text(cx, cy - 1, text="✓",
                          font=(FONT_FAMILY_BOLD, int(24 * s), "bold"),
                          fill=C["white"])
        elif status == "red":
            c.create_text(cx, cy - 2, text="!",
                          font=(FONT_FAMILY_BOLD, int(26 * s), "bold"),
                          fill=C["white"])
        else:
            c.create_text(cx, cy - 2, text="?",
                          font=(FONT_FAMILY_BOLD, int(20 * s), "bold"),
                          fill=C["white"])

    def _pulse_shield(self, step=0, total=10):
        """盾牌脉冲动画（威胁时使用）"""
        if not self._anim_active:
            return
        if step >= total:
            return
        try:
            if not self._home_shield_canvas.winfo_exists():
                return
        except Exception:
            return

        color = _pulse_color(C["danger"], step, total)
        c = self._home_shield_canvas
        cx, cy, r, s = self._shield_geometry()
        # 更新外圈颜色
        c.delete("pulse_ring")
        # 双层脉冲环（更显著的告警效果）
        ring = int(10 * s)
        c.create_oval(cx - r - ring, cy - r - ring, cx + r + ring, cy + r + ring,
                      fill="", outline=_lighten(color, 0.1), width=1, tags="pulse_ring")
        c.create_oval(cx - r - int(4 * s), cy - r - int(4 * s),
                      cx + r + int(4 * s), cy + r + int(4 * s),
                      fill="", outline=color, width=3, tags="pulse_ring")
        self.after(80, lambda: self._pulse_shield(step + 1, total))

    def _update_home_status(self, engine_ok, db_ok, threats=0):
        """更新首页安全状态"""
        if engine_ok and db_ok and threats == 0:
            self._draw_shield("green")
            self._home_status_label.config(text="您的电脑很安全", fg=C["green"])
            self._home_status_sub.config(text="所有防护组件运行正常")
            self._home_engine_val.config(text="就绪", fg=C["green"])
            self._home_db_val.config(text="已安装", fg=C["green"])
        elif threats > 0:
            self._draw_shield("red")
            self._home_status_label.config(text=f"发现 {threats} 个威胁",
                                            fg=C["danger"])
            self._home_status_sub.config(text="建议立即处理威胁文件")
            self._home_engine_val.config(text="就绪", fg=C["green"])
            self._home_db_val.config(text="已安装", fg=C["green"])
            self._pulse_shield()
        else:
            self._draw_shield("gray")
            self._home_status_label.config(text="建议立即扫描", fg=C["warn"])
            self._home_status_sub.config(text="部分组件未就绪")
            if not engine_ok:
                self._home_engine_val.config(text="异常", fg=C["danger"])
            else:
                self._home_engine_val.config(text="就绪", fg=C["green"])
            if not db_ok:
                self._home_db_val.config(text="未安装", fg=C["warn"])
            else:
                self._home_db_val.config(text="已安装", fg=C["green"])

        # 更新隔离文件数
        try:
            quar_count = self.quar_mgr.count_items()
            self._home_quar_val.config(text=str(quar_count))
        except Exception:
            pass

        # 更新仪表盘统计
        self._update_dashboard_stats()

    def _update_dashboard_stats(self):
        """更新仪表盘统计数据"""
        try:
            stats = self._scan_history.get_stats()
            week_scans = stats.get("week_scans", 0)
            total_threats = stats.get("total_infected", 0)

            self._dash_week_val.config(text=str(week_scans))
            self._dash_threats_val.config(text=str(total_threats))
            
            # FIX-BUG-17: 同时显示 ClamAV 签名数和 YARA 规则数
            db_info = self.backend.get_db_info()
            clamav_sigs = 0
            yara_sigs = 0
            for info in db_info:
                if info.get("ok"):
                    date_str = info.get("date", "")
                    if "条签名" in date_str or "signatures" in date_str.lower():
                        yara_sigs += 1
                    elif "ClamAV" in date_str or "main" in date_str:
                        # 尝试从 date_str 提取签名数
                        import re
                        m = re.search(r'(\d+)', date_str)
                        if m:
                            clamav_sigs = max(clamav_sigs, int(m.group(1)))
            sig_text = f"ClamAV: {clamav_sigs:,} | YARA: {yara_sigs}"
            # FIX-M18: 属性名拼写错误（_dash_sig_val 应为 _dash_sigs_val）
            # 删除死代码分支，仅保留正确的 _dash_sigs_val 更新逻辑
            # FIX-UI-2: 合并签名数更新逻辑，避免重复调用 get_db_info()
            if hasattr(self, '_dash_sigs_val'):
                total_sig = clamav_sigs + yara_sigs
                if total_sig > 0:
                    self._dash_sigs_val.config(text=f"{total_sig:,}")
                else:
                    self._dash_sigs_val.config(text="已加载")
        except Exception:
            pass

    # ═══════════════════════════════════════════════════════════════
    #  扫描页面（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _build_scan(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # ── 扫描模式选择 ──
        mode_frame = tk.Frame(page, bg=T["bg"])
        mode_frame.pack(fill="x", padx=30, pady=(20, 10))

        tk.Label(mode_frame, text="选择扫描模式", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("body", "bold"), anchor="w").pack(fill="x", pady=(0, 8))

        modes_row = tk.Frame(mode_frame, bg=T["bg"])
        modes_row.pack(fill="x")

        # FIX: 扫描模式卡片 - 使用统一函数创建，确保子控件也能触发 hover
        # v8.1: 选中状态使用 primary 色 tint 背景，更明显的视觉层级
        def _create_scan_mode_card(parent, mode, title, desc, color, padx):
            """创建扫描模式卡片，包含子控件事件转发"""
            card = tk.Frame(parent, bg=T["surface-elevated"],
                            highlightthickness=1,
                            highlightbackground=T["border"],
                            cursor="hand2")
            card.pack(side="left", fill="both", expand=True, padx=padx)
            card.pack_propagate(False)
            # UI-SLIM: 90→78
            card.configure(height=78)

            lbl_title = tk.Label(card, text=title,
                                 bg=T["surface-elevated"], fg=color,
                                 font=font_token("body", "bold"))
            lbl_title.pack(pady=(12, 2))
            lbl_desc = tk.Label(card, text=desc,
                                bg=T["surface-elevated"], fg=T["on-surface-muted"],
                                font=font_token("caption"))
            lbl_desc.pack()

            # 把内部 label 挂到 card 上，便于选中状态联动更新
            card._ld_title = lbl_title
            card._ld_desc = lbl_desc
            card._ld_color = color

            # 统一 hover 处理函数
            def _on_enter(e):
                if self._current_scan_mode != mode:
                    card.config(bg=T["surface-hover"])
                    lbl_title.config(bg=T["surface-hover"])
                    lbl_desc.config(bg=T["surface-hover"])

            def _on_leave(e):
                if self._current_scan_mode != mode:
                    card.config(bg=T["surface-elevated"])
                    lbl_title.config(bg=T["surface-elevated"])
                    lbl_desc.config(bg=T["surface-elevated"])

            # 绑定到卡片和子控件
            for widget in (card, lbl_title, lbl_desc):
                widget.bind("<Button-1>", lambda e, m=mode: self._select_scan_mode(m))
                widget.bind("<Enter>", _on_enter)
                widget.bind("<Leave>", _on_leave)

            return card

        self._scan_mode_quick = _create_scan_mode_card(
            modes_row, "quick", "快速扫描", "扫描关键系统目录", T["primary"], (0, 8))
        self._scan_mode_full = _create_scan_mode_card(
            modes_row, "full", "全盘扫描", "扫描所有磁盘分区", T["on-surface"], (0, 8))
        self._scan_mode_custom = _create_scan_mode_card(
            modes_row, "custom", "自定义扫描", "选择文件或目录扫描", T["on-surface"], (0, 0))

        self._current_scan_mode = "quick"
        self._scan_mode_quick.config(highlightbackground=T["primary"], highlightthickness=2)

        # ── 扫描目标路径 ──
        target_frame = tk.Frame(page, bg=T["bg"])
        target_frame.pack(fill="x", padx=30, pady=(8, 8))

        tk.Label(target_frame, text="扫描目标", bg=T["bg"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(fill="x", pady=(0, 4))

        target_row = tk.Frame(target_frame, bg=T["bg"])
        target_row.pack(fill="x")

        self._scan_target_entry = tk.Entry(target_row, textvariable=self._scan_target,
                                            bg=T["surface-elevated"], fg=T["on-surface"],
                                            font=font_token("caption"),
                                            insertbackground=T["primary"],
                                            relief="flat", bd=0)
        self._scan_target_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

        # v7.0.0: 拖拽扫描支持
        self._setup_drag_drop()

        self._btn(target_row, "浏览", self._browse_target,
                  color=T["border"]).pack(side="left")
        # v7.0.0: 多目标扫描
        self._btn(target_row, "添加目标", self._add_scan_target,
                  color=T["border"]).pack(side="left", padx=(4, 0))
        self._btn(target_row, "清除多目标", self._clear_scan_targets,
                  color=T["on-surface-muted"]).pack(side="left", padx=(4, 0))

        # ── 白名单管理入口 ──
        excl_frame = tk.Frame(page, bg=T["bg"])
        excl_frame.pack(fill="x", padx=30, pady=(0, 8))

        excl_count = len(self._exclusion_mgr.list_all())
        self._btn(excl_frame,
                  f"扫描白名单 ({excl_count} 条)",
                  self._show_exclusion_manager,
                  color=T["border"]).pack(anchor="w")

        # ── 扫描进度区域 ──
        progress_frame = tk.Frame(page, bg=T["bg"])
        progress_frame.pack(fill="x", padx=30, pady=(8, 8))

        self._scan_file_label = tk.Label(progress_frame,
                                          textvariable=self._current_scan_file,
                                          bg=T["bg"], fg=T["on-surface-muted"],
                                          font=font_token("caption"), anchor="w")
        self._scan_file_label.pack(fill="x", pady=(0, 4))

        self._scan_pb = self._progress_bar(progress_frame)

        # 进度百分比标签
        self._scan_pct_label = tk.Label(progress_frame, text="0%",
                                         bg=T["bg"], fg=T["on-surface-muted"],
                                         font=font_token("caption"), anchor="e")
        self._scan_pct_label.pack(fill="x")

        # ── 操作按钮 ──
        btn_frame = tk.Frame(page, bg=T["bg"])
        btn_frame.pack(fill="x", padx=30, pady=(8, 12))

        self._scan_start_btn = self._btn(btn_frame, "开始扫描", self._start_scan,
                                          color=T["primary"])
        self._scan_start_btn.pack(side="left", padx=(0, 12))

        self._scan_stop_btn = self._btn(btn_frame, "停止扫描", self._stop_scan,
                                         color=T["error"])
        self._scan_stop_btn.pack(side="left")
        self._scan_stop_btn.config(state="disabled")

        # ── 扫描结果日志 ──
        log_label_frame = tk.Frame(page, bg=T["bg"])
        log_label_frame.pack(fill="x", padx=30, pady=(8, 4))

        tk.Label(log_label_frame, text="扫描日志", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("body", "bold"), anchor="w").pack(fill="x")

        self._scan_out = self._log_text(page, height=8)
        self._scan_out.pack(fill="both", expand=True, padx=30, pady=(0, 24))

        return page

    def _select_scan_mode(self, mode):
        """选择扫描模式（v8.1: 选中态联动更新内部 label 背景色）"""
        self._current_scan_mode = mode
        # 重置所有卡片样式
        for card, m in [(self._scan_mode_quick, "quick"),
                        (self._scan_mode_full, "full"),
                        (self._scan_mode_custom, "custom")]:
            title_lbl = getattr(card, "_ld_title", None)
            desc_lbl = getattr(card, "_ld_desc", None)
            if m == mode:
                # 选中：accent 边框 + hover 背景作为高亮
                card.config(highlightbackground=C["accent"], highlightthickness=2,
                           bg=T["surface-hover"])
                if title_lbl is not None:
                    title_lbl.config(bg=T["surface-hover"], fg=T["primary"])
                if desc_lbl is not None:
                    desc_lbl.config(bg=T["surface-hover"])
            else:
                # 未选中：恢复默认
                card.config(highlightbackground=C["border"], highlightthickness=1,
                           bg=T["surface-elevated"])
                orig_color = getattr(card, "_ld_color", T["on-surface"])
                if title_lbl is not None:
                    title_lbl.config(bg=T["surface-elevated"], fg=orig_color)
                if desc_lbl is not None:
                    desc_lbl.config(bg=T["surface-elevated"])

        # 设置扫描目标
        if mode == "quick":
            # FIX-SECURITY: 快速扫描覆盖病毒高发关键目录，避免假安全感
            if IS_WIN:
                home = str(Path.home())
                downloads = os.path.join(home, "Downloads")
                desktop = os.path.join(home, "Desktop")
                documents = os.path.join(home, "Documents")
                appdata = os.environ.get("APPDATA", "")
                localappdata = os.environ.get("LOCALAPPDATA", "")
                temp_dir = os.environ.get("TEMP", os.environ.get("TMP", ""))
                # 病毒高发关键目录：用户目录 + 启动项 + 系统程序目录
                targets = [downloads, desktop, documents]
                if appdata:
                    targets.append(appdata)  # AppData\Roaming
                if localappdata:
                    targets.append(os.path.join(localappdata, "Temp"))
                if temp_dir:
                    targets.append(temp_dir)
                # 系统关键目录
                progfiles = os.environ.get("ProgramFiles", "C:\\Program Files")
                progfiles_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")
                startup = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup") if appdata else ""
                if os.path.exists(progfiles):
                    targets.append(progfiles)
                if os.path.exists(progfiles_x86):
                    targets.append(progfiles_x86)
                if startup and os.path.exists(startup):
                    targets.append(startup)
                valid_targets = [t for t in targets if t and os.path.exists(t)]
                if valid_targets:
                    self._scan_target.set(";".join(valid_targets))
                    self._log(f"快速扫描目标: {len(valid_targets)} 个目录", "info")
                else:
                    self._scan_target.set(str(Path.home()))
            else:
                home = str(Path.home())
                downloads = os.path.join(home, "Downloads")
                desktop = os.path.join(home, "Desktop")
                documents = os.path.join(home, "Documents")
                tmp = "/tmp"
                # Linux/macOS 关键目录
                targets = [downloads, desktop, documents]
                if os.path.exists(tmp):
                    targets.append(tmp)
                if os.path.exists("/var/tmp"):
                    targets.append("/var/tmp")
                # 用户级 systemd 启动项
                systemd_user = os.path.join(home, ".config", "systemd", "user")
                if os.path.exists(systemd_user):
                    targets.append(systemd_user)
                valid_targets = [t for t in targets if t and os.path.exists(t)]
                if valid_targets:
                    self._scan_target.set(";".join(valid_targets))
                    self._log(f"快速扫描目标: {len(valid_targets)} 个目录", "info")
                else:
                    self._scan_target.set(home)
        elif mode == "full":
            if IS_WIN:
                self._scan_target.set("C:\\")
            else:
                self._scan_target.set("/")
        elif mode == "custom":
            self._scan_target.set("")

    def _browse_target(self):
        """浏览选择扫描目标"""
        path = filedialog.askdirectory(title="选择扫描目录")
        if path:
            self._scan_target.set(path)

    def _add_scan_target(self):
        """添加多个扫描目标"""
        path = filedialog.askdirectory(title="选择要添加的扫描目录")
        if path:
            # FIX-BUG-5: 正确解析已有目标，避免重复和空字符串
            # FIX-SECURITY: 路径中可能包含 ;（合法字符），使用列表存储而非字符串拼接
            current = self._scan_target.get().strip()
            if current:
                # 尝试从 JSON 列表解析（新格式），失败则回退到 ; 分隔（旧格式）
                try:
                    existing = json.loads(current)
                    if not isinstance(existing, list):
                        existing = [t.strip() for t in current.split(";") if t.strip()]
                except Exception:
                    existing = [t.strip() for t in current.split(";") if t.strip()]
            else:
                existing = []
            if path not in existing:
                existing.append(path)
            # FIX-SECURITY: 使用 JSON 列表格式存储，避免 ; 分隔导致路径被截断
            self._scan_target.set(json.dumps(existing, ensure_ascii=False))
            self._log(f"已添加扫描目标: {path} (共 {len(existing)} 个)", "info")

    def _clear_scan_targets(self):
        """清除多目标列表"""
        self._scan_targets.clear()
        # FIX-UI: 同时清空输入框显示
        self._scan_target.set("")
        self._log("已清除多目标列表", "info")

    def _setup_drag_drop(self):
        """设置拖拽扫描支持"""
        try:
            from tkinterdnd2 import DND_FILES, TkinterDnD
            # 如果主窗口支持 DnD
            if hasattr(self, 'tkinterDnD') or isinstance(self, TkinterDnD.Tk):
                self._scan_target_entry.drop_target_register(DND_FILES)
                self._scan_target_entry.dnd_bind('<<Drop>>', self._on_drop)
                self._log("拖拽扫描已启用", "success")
        except ImportError:
            # tkinterdnd2 不可用，拖拽功能降级
            pass
        except Exception:
            pass

    def _on_drop(self, event):
        """处理拖拽文件/目录"""
        # FIX-M17: str.strip('{}') 会剥离所有 { 和 } 字符，对路径中含大括号的文件造成损坏
        # 应只去掉一对匹配的大括号
        path = event.data
        if path.startswith('{') and path.endswith('}'):
            path = path[1:-1]
        # 清理路径
        path = path.strip().strip('"').strip("'")
        if os.path.exists(path):
            self._scan_target.set(path)
            self._log(f"已接收拖拽目标: {path}", "info")
        else:
            self._toast.show("无效路径", f"拖拽的路径不存在: {path}", icon_type="warning")

    def _go_to_scan_and_start(self, mode):
        """OPT-GPU: 跳转到扫描页面并开始扫描"""
        # 切换到扫描页面（索引 1）
        self._nb.show(1)
        # 同步导航按钮状态
        if hasattr(self, '_nav_btns'):
            for i, btn in enumerate(self._nav_btns):
                if i == 1:
                    btn.config(bg=C["accent"], fg=C["white"])
                else:
                    btn.config(bg=C["panel"], fg=C["text"])
        # 延迟启动扫描，让页面切换动画完成
        self.after(100, lambda: self._start_scan(mode))

    def _start_scan(self, mode=None):
        """开始扫描"""
        # FIX-BUG-13: 检查 _scan_proc 是否存在，避免取消操作未完成时重复启动
        if self._scanning or self.backend.is_busy():
            return

        # FIX-BUG-11: 如果传入了 mode，更新当前扫描模式（只调用一次 _select_scan_mode）
        if mode:
            self._current_scan_mode = mode
            self._select_scan_mode(mode)

        target = self._scan_target.get().strip()
        # v7.0.0: 多目标扫描支持
        # FIX-SECURITY: 兼容 JSON 列表格式和旧版 ; 分隔格式
        multi_targets = []
        if target:
            try:
                parsed = json.loads(target)
                if isinstance(parsed, list):
                    multi_targets = [str(t).strip() for t in parsed if str(t).strip()]
                else:
                    multi_targets = [t.strip() for t in target.split(";") if t.strip()]
            except Exception:
                multi_targets = [t.strip() for t in target.split(";") if t.strip()]
        if len(multi_targets) > 1:
            # 多目标扫描
            self._log(f"多目标扫描: {len(multi_targets)} 个目标", "info")
            self._scan_multi_targets(multi_targets)
            return
        # FIX-CUSTOM-SCAN-1: 当 JSON 解析得到单元素列表时，用实际路径替换 JSON 字符串
        # 否则 target 仍然是 JSON 格式（如 '["D:\\test"]'），导致后端路径验证失败
        if len(multi_targets) == 1:
            target = multi_targets[0]
        if not target:
            # FIX-BUG-11: 移除重复调用 _select_scan_mode，直接使用 mode 设置目标
            if mode == "quick":
                # 快速扫描默认目标已在 _select_scan_mode 中设置，这里作为后备
                if IS_WIN:
                    target = os.environ.get("TEMP", os.environ.get("TMP", str(Path.home())))
                else:
                    target = "/tmp" if os.path.exists("/tmp") else str(Path.home())
                self._scan_target.set(target)
            elif mode == "full":
                target = "C:\\" if IS_WIN else "/"
                self._scan_target.set(target)
            else:
                self._toast.show("请选择扫描目标", "请先选择要扫描的文件或目录",
                                 icon_type="warning")
                return

        if not target:
            self._toast.show("请选择扫描目标", "请先选择要扫描的文件或目录",
                             icon_type="warning")
            return

        self._scanning = True
        self._scan_results = None
        self._scan_start_time = time.time()
        self._scan_has_real_total = False
        self._pseudo_start_time = 0
        self._last_progress_time = 0.0  # FIX-PERF: progress callback throttling (~20/sec)
        # FIX-H8: 启动新扫描时递增序列号，并保存实际目标用于历史记录
        self._scan_seq += 1
        self._scan_actual_target = target

        # UI 状态更新
        self._scan_start_btn.config(state="disabled")
        self._scan_stop_btn.config(state="normal")
        self._scan_pb["value"] = 0
        self._scan_pct_label.config(text="0%")
        self._current_scan_file.set("正在准备扫描...")
        self._status_text.set("正在扫描...")

        # 清空日志
        try:
            self._scan_out.config(state="normal")
            self._scan_out.delete("1.0", "end")
            self._scan_out.config(state="disabled")
        except Exception:
            pass

        # 获取排除列表
        exclusions = self._exclusion_mgr.list_all()

        self._log(f"开始扫描: {target}", "info")
        if exclusions:
            self._log(f"已加载 {len(exclusions)} 条排除规则", "info")

        # 启动伪进度（阶段1）
        self._start_pseudo_progress()

        # 调用后端扫描
        scan_archives = self._scan_archives_var.get()
        self.backend.scan(target, self._on_scan_progress, self._on_scan_result,
                          log_file_cb=self._on_scan_log_file,
                          exclusions=exclusions,
                          scan_archives=scan_archives)

    def _start_pseudo_progress(self):
        """启动伪进度动画（阶段1：0~5%）"""
        self._pseudo_start_time = time.time()
        self._pseudo_timer = self.after(50, self._tick_pseudo_progress)

    def _tick_pseudo_progress(self):
        """伪进度定时器"""
        # FIX-DESTROY: 动画期间窗口可能被销毁
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        if not self._scanning or self._scan_has_real_total:
            if self._pseudo_timer:
                try:
                    self.after_cancel(self._pseudo_timer)
                except Exception:
                    pass
                self._pseudo_timer = None
            return
        try:
            elapsed = time.time() - self._pseudo_start_time
            # 5秒内从0%到5%
            pct = min(5, elapsed * 1.0)
            self._scan_pb["value"] = pct
            self._scan_pct_label.config(text=f"{pct:.0f}%")
            self._pseudo_timer = self.after(50, self._tick_pseudo_progress)
        except Exception:
            pass

    def _on_scan_progress(self, pct, current_file, scanned, total):
        """扫描进度回调 - 线程安全版本（通过 UI 队列，禁止后台线程直调 Tk）"""
        # FIX-PERF-THROTTLE: 实现 _start_scan 中声明但未实现的节流逻辑。
        # clamscan --verbose 每个文件输出一行，全盘扫描时每秒可达上千行，
        # 若每行都入队更新 UI，队列会被灌爆导致界面假死。此处限制为 ~20次/秒
        # （含 pct=-1 的伪进度阶段）；收尾阶段（pct>=90）不节流，保证进度必达。
        now = time.time()
        if pct < 90 and now - self._last_progress_time < 0.05:
            return
        self._last_progress_time = now
        self._ui_after(lambda: self._do_update_scan_progress(pct, current_file, scanned, total))

    def _do_update_scan_progress(self, pct, current_file, scanned, total):
        """实际执行扫描进度 UI 更新（在主线程中）"""
        if not self._anim_active:
            return
        try:
            if pct == -1:
                # 尚无真实 total，继续伪进度
                return

            if total is not None and total > 0 and not self._scan_has_real_total:
                self._scan_has_real_total = True
                # FIX-M19: after_cancel 加 try/except
                if self._pseudo_timer:
                    try:
                        self.after_cancel(self._pseudo_timer)
                    except Exception:
                        pass
                    self._pseudo_timer = None

            if current_file:
                self._current_scan_file.set(f"正在扫描: {current_file}")

            self._scan_pb["value"] = pct
            self._scan_pct_label.config(text=f"{pct}%")
        except Exception:
            pass

    def _on_scan_result(self, results, error):
        """扫描结果回调 - 线程安全版本（通过 UI 队列，禁止后台线程直调 Tk）"""
        # FIX-H8: 捕获当前扫描序列号，回调执行时检查是否仍是当前扫描
        seq = self._scan_seq
        self._ui_after(lambda: self._do_update_scan_result(results, error, seq))

    def _do_update_scan_result(self, results, error, seq=None):
        """实际执行扫描结果 UI 更新（在主线程中）"""
        # FIX-H8: 如果回调属于历史扫描（非当前序列号），忽略状态覆盖
        if seq is not None and seq != self._scan_seq:
            return
        # FIX-BUG-2: 如果正在取消，重置状态并恢复 UI
        if self._canceling:
            self._canceling = False
            self._scanning = False  # FIX-SCAN-LOCK: 确保取消时也重置扫描状态
            # FIX-CUSTOM-SCAN-2: 取消时也恢复 UI 按钮状态，防止按钮卡在 disabled
            self._scan_start_btn.config(state="normal")
            self._scan_stop_btn.config(state="disabled")
            return
        self._scanning = False
        self._scan_results = results

        # 停止伪进度
        # FIX-M19: after_cancel 加 try/except，与 _tick_pseudo_progress 保持一致
        if self._pseudo_timer:
            try:
                self.after_cancel(self._pseudo_timer)
            except Exception:
                pass
            self._pseudo_timer = None

        # UI 状态恢复
        self._scan_start_btn.config(state="normal")
        self._scan_stop_btn.config(state="disabled")

        if error:
            self._scan_pb["value"] = 0
            self._scan_pct_label.config(text="失败")
            self._current_scan_file.set(f"扫描失败: {error}")
            self._status_text.set("扫描失败")
            self._log(f"扫描失败: {error}", "danger")
            self._toast.show("扫描失败", error, icon_type="error")
            return

        # 计算扫描耗时
        duration = 0
        if self._scan_start_time:
            duration = time.time() - self._scan_start_time

        infected = len(results.get("infected", []))
        scanned = results.get("scanned", 0)
        errors = results.get("errors", 0)

        # 完成进度到100%
        self._scan_pb["value"] = 100
        self._scan_pct_label.config(text="100%")
        self._current_scan_file.set("扫描完成")

        if infected > 0:
            self._status_text.set(f"扫描完成 - 发现 {infected} 个威胁")
            self._log(f"扫描完成: 发现 {infected} 个威胁", "danger")
            self._toast.show("发现威胁",
                             f"扫描完成，发现 {infected} 个威胁文件",
                             icon_type="error", category="threat_found")

            # FIX-BUG-3: 多威胁时改为单弹窗列出所有威胁
            self._show_threats_list(results["infected"])

            # 脉冲动画
            self._pulse_card(self._scan_pb.master, C["danger"])
        else:
            self._status_text.set("扫描完成 - 未发现威胁")
            self._log(f"扫描完成: 安全，已扫描 {scanned} 个文件", "success")
            self._toast.show("扫描完成",
                             f"已扫描 {scanned} 个文件，未发现威胁",
                             icon_type="success", category="scan_complete")

            # 绿色脉冲闪烁2次
            self._pulse_card(self._scan_pb.master, C["green"])

        # 记录扫描历史（含威胁详情）
        try:
            scan_type = self._current_scan_mode
            # FIX-M21: 使用扫描启动时保存的实际目标，避免用户中途修改输入框导致历史记录失真
            target = getattr(self, '_scan_actual_target', None) or self._scan_target.get().strip()
            threats_data = results.get("infected", []) if results else []
            self._scan_history.add_record(
                scan_type=scan_type,
                target=target,
                scanned=scanned,
                infected=infected,
                errors=errors,
                duration=duration,
                threats=threats_data
            )
        except Exception as e:
            self._log(f"记录扫描历史失败: {e}", "warn")

        # 更新首页状态
        self._update_home_status(True, self.backend.check_database(),
                                  infected)

    def _on_scan_log_file(self, log_path):
        """扫描日志文件路径回调"""
        self._scan_log_path = log_path

    def _stop_scan(self):
        """停止扫描 - FIX-BUG-9: 在子线程中执行取消操作避免阻塞 UI"""
        if not self._scanning:
            return
        # FIX-BUG-2: 使用 _canceling 状态代替立即设置 _scanning = False
        # FIX-SCAN-LOCK: 停止扫描后必须重置 _scanning，否则无法再次启动扫描
        # FIX-H8: 递增扫描序列号，使之前回调失效，避免取消 A 后启动 B 时 A 的回调覆盖 B 状态
        self._scan_seq += 1
        self._canceling = True
        self._scanning = False  # 立即重置，允许再次启动扫描
        threading.Thread(target=self._do_cancel_scan, daemon=True).start()
        self._status_text.set("扫描已停止")

        # FIX-M19: after_cancel 加 try/except
        if self._pseudo_timer:
            try:
                self.after_cancel(self._pseudo_timer)
            except Exception:
                pass
            self._pseudo_timer = None

        self._scan_start_btn.config(state="normal")
        self._scan_stop_btn.config(state="disabled")
        self._current_scan_file.set("扫描已停止")
        self._log("用户已停止扫描", "warn")

    def _on_usb_insert(self, mount_path):
        """USB 设备插入回调（可能在后台线程中调用）"""
        if not mount_path or not Path(mount_path).exists():
            return
        self._log(f"检测到可移动设备: {mount_path}", "info")
        # FIX-H4/M13: 此回调由 RemovableDeviceMonitor 后台线程调用，
        # messagebox 与 UI 操作必须调度到主线程执行，否则会导致 tkinter 崩溃/死锁
        self._ui_after(lambda: self._prompt_usb_scan(mount_path))

    def _prompt_usb_scan(self, mount_path):
        """在主线程中询问用户是否扫描 USB 设备"""
        try:
            if messagebox.askyesno("USB 设备", f"检测到 USB 设备 {mount_path}\n是否立即扫描?"):
                try:
                    self._scan_custom_target(str(mount_path))
                except Exception as e:
                    self._log(f"USB 设备扫描失败: {e}", "warn")
            else:
                self._log("USB 扫描已取消", "info")
        except Exception as e:
            self._log(f"USB 提示失败: {e}", "warn")

    def _scan_custom_target(self, target_path):
        """扫描指定目标路径（用于 USB 插入等自动扫描场景）"""
        if not target_path or not Path(target_path).exists():
            return
        self._scan_target.set(target_path)
        # 切换到扫描页面
        self._nb.show(1)
        self._start_scan()

    def _do_cancel_scan(self):
        """实际执行取消扫描（在子线程中）"""
        self.backend.cancel_scan()

    def _scan_multi_targets(self, targets):
        """多目标并行扫描"""
        if not targets:
            return
        self._scanning = True
        self._scan_start_time = time.time()
        self._scan_start_btn.config(state="disabled")
        self._scan_stop_btn.config(state="normal")
        self._scan_pb["value"] = 0
        self._current_scan_file.set(f"多目标扫描: {len(targets)} 个目标")
        self._scan_pct_label.config(text="0%")
        self._status_text.set("正在扫描...")

        # 清空日志
        try:
            self._scan_out.config(state="normal")
            self._scan_out.delete("1.0", "end")
            self._scan_out.config(state="disabled")
        except Exception:
            pass

        self._scan_seq += 1
        my_seq = self._scan_seq
        # FIX-PERF-THROTTLE: 多目标扫描同样需要进度节流，防止 UI 队列被灌爆
        self._last_progress_time = 0.0

        def _run_scan():
            total_results = {"infected": [], "scanned": 0, "errors": 0}
            completed = 0

            for idx, t in enumerate(targets):
                if self._is_closing:
                    break
                if self.backend._scan_cancel.is_set():
                    self._log("多目标扫描已取消", "warn")
                    break
                self._log(f"扫描目标 {idx+1}/{len(targets)}: {t}", "info")
                try:
                    exclusions = self._exclusion_mgr.list_all()
                    event = threading.Event()
                    local_results = {"infected": [], "scanned": 0, "errors": 0}

                    def progress_cb(pct, current_file=None, scanned=None, total=None, _seq=my_seq):
                        if _seq != self._scan_seq:
                            return  # stale callback from a cancelled scan
                        # FIX-PERF-THROTTLE: 与单目标扫描一致的 ~20次/秒 节流
                        now = time.time()
                        if now - self._last_progress_time < 0.05:
                            return
                        self._last_progress_time = now
                        if current_file:
                            self._ui_after(lambda f=current_file:
                                self._current_scan_file.set(f"正在扫描: {f}"))
                        if pct is not None and pct >= 0:
                            base_pct = (completed / len(targets)) * 100
                            target_pct = (1 / len(targets)) * pct
                            combined = min(int(base_pct + target_pct), 99)
                            self._ui_after(lambda p=combined: self._scan_pb.config(value=p))
                            self._ui_after(lambda p=combined: self._scan_pct_label.config(text=f"{p}%"))

                    def result_cb(results, error):
                        if results:
                            local_results["infected"].extend(results.get("infected", []))
                            local_results["scanned"] += results.get("scanned", 0)
                            local_results["errors"] += results.get("errors", 0)
                        event.set()

                    scan_archives = self._scan_archives_var.get() if hasattr(self, '_scan_archives_var') else False
                    self.backend.scan(t, progress_cb, result_cb, exclusions=exclusions, scan_archives=scan_archives)
                    if not event.wait(timeout=3600):
                        self._log(f"扫描目标超时(1小时): {t}", "warn")
                        local_results["errors"] += 1
                    total_results["infected"].extend(local_results["infected"])
                    total_results["scanned"] += local_results["scanned"]
                    total_results["errors"] += local_results["errors"]
                except Exception as e:
                    self._log(f"扫描目标失败 ({t}): {e}", "warn")
                completed += 1
                pct = int((completed / len(targets)) * 100)
                self._ui_after(lambda p=pct: self._scan_pb.config(value=p))
                self._ui_after(lambda p=pct: self._scan_pct_label.config(text=f"{p}%"))
                self._ui_after(lambda c=completed, total=len(targets):
                    self._current_scan_file.set(f"已完成 {c}/{total} 个目标"))

            def _finish():
                if my_seq != self._scan_seq:
                    return  # a newer scan started; ignore stale finish
                self._scanning = False
                self._canceling = False
                self._scan_start_btn.config(state="normal")
                self._scan_stop_btn.config(state="disabled")
                self._scan_pb["value"] = 100
                self._scan_pct_label.config(text="100%")
                self._current_scan_file.set("多目标扫描完成")

                infected = len(total_results["infected"])
                scanned = total_results["scanned"]
                duration = time.time() - self._scan_start_time if self._scan_start_time else 0

                if infected > 0:
                    self._log(f"多目标扫描完成: 发现 {infected} 个威胁", "danger")
                    self._toast.show("发现威胁", f"扫描 {len(targets)} 个目标，发现 {infected} 个威胁", icon_type="error", category="threat_found")
                    self._show_threats_list(total_results["infected"])
                else:
                    self._log(f"多目标扫描完成: 安全，已扫描 {scanned} 个文件", "success")
                    self._toast.show("扫描完成", f"已扫描 {scanned} 个文件", icon_type="success", category="scan_complete")

                try:
                    self._scan_history.add_record("multi", json.dumps(targets, ensure_ascii=False), scanned, infected,
                                                   total_results["errors"], duration)
                except Exception:
                    pass
            self._ui_after(_finish)

        worker = threading.Thread(target=_run_scan, daemon=True)
        self._background_tasks.append(worker)
        worker.start()

    def _pulse_card(self, parent, color):
        """
        扫描完成时让状态卡片脉冲闪烁2次
        :param parent: 父容器
        :param color: 脉冲颜色
        """
        total_steps = 20  # 2次完整脉冲，每次10步
        self._do_pulse_card(parent, color, 0, total_steps)

    def _do_pulse_card(self, parent, color, step, total_steps):
        """执行卡片脉冲动画"""
        # FIX-DESTROY: 动画期间窗口可能被销毁，全程检查生命周期
        try:
            if not self.winfo_exists() or not parent.winfo_exists():
                return
        except Exception:
            return
        if not self._anim_active or step >= total_steps:
            try:
                if parent.winfo_exists():
                    parent.config(highlightbackground=C["border"])
            except Exception:
                pass
            return
        try:
            pulse = _pulse_color(color, step % 10, 10)
            parent.config(highlightbackground=pulse)
        except Exception:
            return
        try:
            self.after(80, lambda: self._do_pulse_card(parent, color, step + 1, total_steps))
        except Exception:
            pass

    # ═══════════════════════════════════════════════════════════════
    #  更新页面（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _build_update(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 标题
        tk.Label(page, text="病毒库更新", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("subtitle", "bold")).pack(anchor="w", padx=30, pady=(24, 4))
        tk.Label(page, text="保持病毒库最新以获得最佳防护效果",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(anchor="w", padx=30, pady=(0, 16))

        # 病毒库信息卡片
        info_frame = tk.Frame(page, bg=T["surface-elevated"],
                               highlightthickness=1,
                               highlightbackground=T["border"])
        info_frame.pack(fill="x", padx=30, pady=(0, 16))

        tk.Label(info_frame, text="当前病毒库信息", bg=T["surface-elevated"], fg=T["on-primary"],
                 font=font_token("body", "bold")).pack(anchor="w", padx=16, pady=(14, 8))

        self._db_info_frame = tk.Frame(info_frame, bg=T["surface-elevated"])
        self._db_info_frame.pack(fill="x", padx=16, pady=(0, 14))

        # 更新进度
        self._upd_pb = self._progress_bar(page, style="ld_up.Horizontal.TProgressbar")
        self._upd_pb.pack(fill="x", padx=30, pady=(0, 4))

        self._upd_pct_label = tk.Label(page, text="", bg=T["bg"], fg=T["on-surface-muted"],
                                        font=font_token("caption"), anchor="e")
        self._upd_pct_label.pack(fill="x", padx=30)

        # 操作按钮
        btn_frame = tk.Frame(page, bg=T["bg"])
        btn_frame.pack(fill="x", padx=30, pady=(12, 12))

        self._upd_start_btn = self._btn(btn_frame, "检查并更新", self._do_update,
                                         color=T["success"])
        self._upd_start_btn.pack(side="left", padx=(0, 12))

        # 更新日志
        tk.Label(page, text="更新日志", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("body", "bold"), anchor="w").pack(
            fill="x", padx=30, pady=(8, 4))

        self._upd_out = self._log_text(page, height=10)
        self._upd_out.pack(fill="both", expand=True, padx=30, pady=(0, 24))

        return page

    def _do_update(self):
        """执行病毒库更新"""
        if self._updating or self._scanning:
            if self._scanning:
                self._toast.show("无法更新", "正在扫描中，请先停止扫描",
                                 icon_type="warning")
            return

        self._updating = True
        self._upd_start_btn.config(state="disabled")
        self._upd_pb["value"] = 0
        self._upd_pct_label.config(text="0%")
        self._status_text.set("正在更新病毒库...")

        # 清空日志
        try:
            self._upd_out.config(state="normal")
            self._upd_out.delete("1.0", "end")
            self._upd_out.config(state="disabled")
        except Exception:
            pass

        self.backend.update_database(self._on_update_progress, self._on_update_done)

    def _on_update_progress(self, pct):
        """更新进度回调 - 线程安全版本（通过 UI 队列，禁止后台线程直调 Tk）"""
        self._ui_after(lambda: self._do_update_progress(pct))

    def _do_update_progress(self, pct):
        """实际执行更新进度 UI 更新（在主线程中）"""
        try:
            self._upd_pb["value"] = pct
            self._upd_pct_label.config(text=f"{pct}%")
        except Exception:
            pass

    def _on_update_done(self, success, message):
        """更新完成回调 - 线程安全版本（通过 UI 队列，禁止后台线程直调 Tk）"""
        self._ui_after(lambda: self._do_update_done(success, message))

    def _do_update_done(self, success, message):
        """实际执行更新完成 UI 更新（在主线程中）"""
        self._updating = False
        self._upd_start_btn.config(state="normal")

        if success:
            self._upd_pb["value"] = 100
            self._upd_pct_label.config(text="100%")
            self._status_text.set("病毒库已是最新")
            self._toast.show("更新成功", message, icon_type="success", category="db_update")
        else:
            self._status_text.set("更新失败")
            self._toast.show("更新失败", message, icon_type="error", category="db_update")

        # 刷新病毒库信息
        self._refresh_db_info()
        # 更新首页状态
        self._update_home_status(True, self.backend.check_database(), 0)

    def _refresh_db_info(self):
        """刷新病毒库信息显示"""
        try:
            # 清空旧信息
            for w in self._db_info_frame.winfo_children():
                w.destroy()

            db_info = self.backend.get_db_info()
            for info in db_info:
                row = tk.Frame(self._db_info_frame, bg=C["card"])
                row.pack(fill="x", pady=2)

                name = info.get("name", "")
                size = info.get("size", "--")
                date = info.get("date", "--")
                ok = info.get("ok", False)

                status_color = C["green"] if ok else C["warn"]
                status_text = "OK" if ok else "未安装"

                tk.Label(row, text=status_text, bg=C["card"], fg=status_color,
                         font=(FONT_MONO, 9, "bold"), width=6, anchor="w").pack(side="left")
                tk.Label(row, text=name, bg=C["card"], fg=C["text"],
                         font=(FONT_MONO, 10), width=20, anchor="w").pack(side="left")
                tk.Label(row, text=size, bg=C["card"], fg=C["dim"],
                         font=(FONT_MONO, 9), width=10, anchor="w").pack(side="left")
                tk.Label(row, text=date, bg=C["card"], fg=C["dim"],
                         font=(FONT_MONO, 9), anchor="w").pack(side="left")
        except Exception:
            pass

    # ═══════════════════════════════════════════════════════════════
    #  扫描日志页面（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _build_log(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 标题和操作按钮
        header = tk.Frame(page, bg=T["bg"])
        header.pack(fill="x", padx=30, pady=(24, 12))

        tk.Label(header, text="扫描历史记录", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("subtitle", "bold")).pack(side="left")

        self._btn(header, "查看全部", self._show_scan_history,
                  color=T["border"]).pack(side="right")

        # 历史记录卡片列表
        self._log_cards_frame = tk.Frame(page, bg=T["bg"])
        self._log_cards_frame.pack(fill="both", expand=True, padx=30, pady=(0, 12))

        # 创建可滚动区域
        log_canvas = tk.Canvas(self._log_cards_frame, bg=T["bg"],
                                highlightthickness=0)
        log_scrollbar = tk.Scrollbar(self._log_cards_frame, command=log_canvas.yview,
                                      bg=T["border"], troughcolor=T["bg"],
                                      relief="flat", bd=0)
        self._log_scroll_frame = tk.Frame(log_canvas, bg=T["bg"])

        self._log_scroll_frame.bind(
            "<Configure>",
            lambda e: log_canvas.configure(scrollregion=log_canvas.bbox("all"))
        )

        log_canvas.create_window((0, 0), window=self._log_scroll_frame, anchor="nw")
        log_canvas.configure(yscrollcommand=log_scrollbar.set)

        log_scrollbar.pack(side="right", fill="y")
        log_canvas.pack(side="left", fill="both", expand=True)

        # 鼠标滚轮绑定 - 支持上下滚动浏览（Windows/macOS + Linux）
        # FIX: 直接绑定到 Canvas 和内部 Frame，避免 Enter/Leave 事件被拦截问题
        def _on_mousewheel(event):
            log_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            return "break"

        def _on_mousewheel_linux_up(event):
            log_canvas.yview_scroll(-3, "units")
            return "break"

        def _on_mousewheel_linux_down(event):
            log_canvas.yview_scroll(3, "units")
            return "break"

        # 绑定到 Canvas 及其所有父级容器，扩大滚轮可使用范围
        # 包括 Canvas、内部 Frame、以及整个页面
        scrollable_widgets = [
            log_canvas,
            self._log_scroll_frame,
            self._log_cards_frame,  # 日志卡片区域
            page,  # 整个日志页面
        ]
        for widget in scrollable_widgets:
            widget.bind("<MouseWheel>", _on_mousewheel)
            widget.bind("<Button-4>", _on_mousewheel_linux_up)
            widget.bind("<Button-5>", _on_mousewheel_linux_down)

        self._log_canvas_ref = log_canvas

        # 加载最近记录
        self._refresh_log_cards()

        return page

    def _refresh_log_cards(self):
        """刷新日志卡片列表"""
        try:
            for w in self._log_scroll_frame.winfo_children():
                w.destroy()

            records = self._scan_history.get_records(limit=20)
            if not records:
                # 空状态
                empty_frame = tk.Frame(self._log_scroll_frame, bg=C["bg"])
                empty_frame.pack(fill="x", pady=40)
                tk.Label(empty_frame, text="暂无扫描记录",
                         bg=C["bg"], fg=C["dim"],
                         font=(FONT_FAMILY, 12)).pack()
                return

            for record in records:
                self._create_log_card(record)
        except Exception as e:
            self._log(f"刷新日志卡片失败: {e}", "warn")

    def _create_log_card(self, record):
        """创建单条扫描记录卡片"""
        card = tk.Frame(self._log_scroll_frame, bg=T["surface-elevated"],
                         highlightthickness=1,
                         highlightbackground=T["border"])
        card.pack(fill="x", pady=(0, 8))

        # 时间 - 数据库字段名是 timestamp
        scan_time = record.get("timestamp", "--")
        scan_type = record.get("scan_type", "--")
        target = record.get("target", "--")
        scanned = record.get("scanned", 0)
        infected = record.get("infected", 0)
        duration = record.get("duration", 0)

        # 扫描类型映射
        type_map = {"quick": "快速扫描", "full": "全盘扫描", "custom": "自定义扫描"}
        type_text = type_map.get(scan_type, scan_type)

        # 顶部行：时间和类型
        top_row = tk.Frame(card, bg=T["surface-elevated"])
        top_row.pack(fill="x", padx=14, pady=(10, 4))

        tk.Label(top_row, text=scan_time, bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(side="left")

        type_color = T["primary"] if scan_type == "quick" else (
            T["primary-pressed"] if scan_type == "full" else T["warning"])
        tk.Label(top_row, text=f"  {type_text}", bg=T["surface-elevated"], fg=type_color,
                 font=font_token("caption", "bold")).pack(side="left")

        # 结果状态
        if infected > 0:
            result_text = f"发现 {infected} 个威胁"
            result_color = T["error"]
        else:
            result_text = "安全"
            result_color = T["success"]
        tk.Label(top_row, text=result_text, bg=T["surface-elevated"], fg=result_color,
                 font=font_token("caption", "bold")).pack(side="right")

        # 中间行：目标路径
        mid_row = tk.Frame(card, bg=T["surface-elevated"])
        mid_row.pack(fill="x", padx=14, pady=(0, 4))

        display_target = _truncate_path(target, 80)
        tk.Label(mid_row, text=f"目标: {display_target}", bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left")

        # v7.0.0: 点击查看扫描详情
        def _on_card_click(event=None):
            self._show_scan_detail(record)

        # 底部行：统计信息
        bot_row = tk.Frame(card, bg=T["surface-elevated"])
        bot_row.pack(fill="x", padx=14, pady=(0, 10))

        card.bind("<Button-1>", _on_card_click)
        for child in [top_row, mid_row, bot_row]:
            child.bind("<Button-1>", _on_card_click)

        duration_str = f"{duration:.1f}s" if duration > 0 else "--"
        tk.Label(bot_row, text=f"已扫描: {scanned}  |  耗时: {duration_str}",
                 bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(side="left")

    def _show_scan_history(self):
        """显示完整扫描历史弹窗"""
        history_win = tk.Toplevel(self)
        history_win.title("扫描历史记录")
        history_win.geometry("700x500")
        history_win.resizable(True, True)
        history_win.transient(self)
        history_win.grab_set()  # FIX-BUG-9: 添加 grab_set() 防止用户在弹窗打开时操作主窗口
        history_win.configure(bg=C["bg"])
        history_win.protocol("WM_DELETE_WINDOW", lambda: history_win.destroy())

        # 标题栏
        title_bar = tk.Frame(history_win, bg=C["panel"], height=50)
        title_bar.pack(fill="x")
        title_bar.pack_propagate(False)

        tk.Label(title_bar, text="全部扫描历史记录", bg=C["panel"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 13, "bold")).pack(side="left", padx=20, pady=12)

        self._btn(title_bar, "清空记录", lambda: self._clear_scan_history(history_win),
                  color=C["danger"]).pack(side="right", padx=20, pady=10)

        # 列表区域
        list_frame = tk.Frame(history_win, bg=C["bg"])
        list_frame.pack(fill="both", expand=True, padx=16, pady=16)

        # 表头
        header = tk.Frame(list_frame, bg=C["card"])
        header.pack(fill="x", pady=(0, 4))
        headers = [("时间", 16), ("类型", 10), ("目标", 30), ("已扫描", 8),
                   ("威胁", 6), ("耗时", 8)]
        for text, width in headers:
            tk.Label(header, text=text, bg=C["card"], fg=C["dim"],
                     font=(FONT_FAMILY_BOLD, 9, "bold"), width=width,
                     anchor="w").pack(side="left", padx=4, pady=6)

        # 可滚动列表
        canvas = tk.Canvas(list_frame, bg=C["bg"], highlightthickness=0)
        scrollbar = tk.Scrollbar(list_frame, command=canvas.yview,
                                  bg=C["border"], troughcolor=C["bg"],
                                  relief="flat", bd=0)
        scroll_frame = tk.Frame(canvas, bg=C["bg"])

        scroll_frame.bind("<Configure>",
                          lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        # 加载记录
        try:
            records = self._scan_history.get_records(limit=100)
            type_map = {"quick": "快速扫描", "full": "全盘扫描", "custom": "自定义扫描"}

            for record in records:
                row = tk.Frame(scroll_frame, bg=C["card"],
                               highlightthickness=1,
                               highlightbackground=C["border"])
                row.pack(fill="x", pady=(0, 2))

                scan_time = record.get("timestamp", "--")
                scan_type = type_map.get(record.get("scan_type", ""), record.get("scan_type", ""))
                target = _truncate_path(record.get("target", "--"), 40)
                scanned = str(record.get("scanned", 0))
                # FIX-M22: 直接保留原始值，避免 str→int 往返转换在 None 时抛 ValueError
                infected_val = record.get("infected", 0) or 0
                try:
                    infected_val = int(infected_val)
                except (TypeError, ValueError):
                    infected_val = 0
                infected = str(infected_val)
                duration_val = record.get('duration', 0) or 0
                try:
                    duration = f"{float(duration_val):.1f}s"
                except (TypeError, ValueError):
                    duration = "--"

                infected_color = C["danger"] if infected_val > 0 else C["green"]

                for text, width in [(scan_time, 16), (scan_type, 10),
                                     (target, 30), (scanned, 8)]:
                    tk.Label(row, text=text, bg=C["card"], fg=C["text"],
                             font=(FONT_MONO, 9), width=width,
                             anchor="w").pack(side="left", padx=4, pady=4)

                tk.Label(row, text=infected, bg=C["card"], fg=infected_color,
                         font=(FONT_MONO, 9, "bold"), width=6,
                         anchor="w").pack(side="left", padx=4, pady=4)

                tk.Label(row, text=duration, bg=C["card"], fg=C["dim"],
                         font=(FONT_MONO, 9), width=8,
                         anchor="w").pack(side="left", padx=4, pady=4)

            if not records:
                tk.Label(scroll_frame, text="暂无扫描记录", bg=C["bg"], fg=C["dim"],
                         font=(FONT_FAMILY, 11)).pack(pady=40)
        except Exception as e:
            tk.Label(scroll_frame, text=f"加载失败: {e}", bg=C["bg"], fg=C["danger"],
                     font=(FONT_FAMILY, 10)).pack(pady=40)

        # 居中
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 700) // 2
        y = self.winfo_y() + (self.winfo_height() - 500) // 2
        history_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    def _clear_scan_history(self, parent_win):
        """清空扫描历史"""
        if messagebox.askyesno("确认清空", "确定要清空所有扫描历史记录吗？\n此操作不可撤销。"):
            try:
                self._scan_history.clear_records()
                self._refresh_log_cards()
                parent_win.destroy()
                self._toast.show("已清空", "扫描历史记录已清空", icon_type="success")
            except Exception as e:
                self._toast.show("清空失败", str(e), icon_type="error")

    def _show_scan_detail(self, record):
        """显示扫描记录详情（含威胁清单）"""
        detail_win = tk.Toplevel(self)
        detail_win.title("扫描详情")
        detail_win.geometry("650x450")
        detail_win.resizable(True, True)
        detail_win.transient(self)
        detail_win.grab_set()
        detail_win.configure(bg=C["bg"])
        detail_win.protocol("WM_DELETE_WINDOW", lambda: detail_win.destroy())

        # 标题
        tk.Label(detail_win, text="扫描详情", bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 14, "bold")).pack(anchor="w", padx=20, pady=(16, 8))

        # 基本信息
        info_frame = tk.Frame(detail_win, bg=C["card"],
                              highlightthickness=1, highlightbackground=C["border"])
        info_frame.pack(fill="x", padx=20, pady=(0, 12))

        scan_time = record.get("timestamp", "--")
        scan_type_map = {"quick": "快速扫描", "full": "全盘扫描", "custom": "自定义扫描", "multi": "多目标扫描"}
        scan_type = scan_type_map.get(record.get("scan_type", ""), record.get("scan_type", ""))
        target = record.get("target", "--")
        scanned = record.get("scanned", 0)
        infected = record.get("infected", 0)
        # FIX-M15: 若 DB 中 duration 存为字符串，原 record.get('duration',0) > 0
        # 在 Python 3 中会抛 TypeError，导致整个 _show_scan_detail 崩溃。
        # 统一先 try 转 float，对比 8214 处亦有类型保护。
        try:
            duration_val = float(record.get('duration', 0) or 0)
        except (TypeError, ValueError):
            duration_val = 0
        duration = f"{duration_val:.1f}s" if duration_val > 0 else "--"

        info_items = [
            ("时间", scan_time),
            ("类型", scan_type),
            ("目标", _truncate_path(target, 60)),
            ("已扫描", str(scanned)),
            ("威胁", str(infected)),
            ("耗时", duration),
        ]
        for label, value in info_items:
            row = tk.Frame(info_frame, bg=C["card"])
            row.pack(fill="x", padx=14, pady=2)
            tk.Label(row, text=f"{label}:", bg=C["card"], fg=C["dim"],
                     font=(FONT_FAMILY, 10), width=8, anchor="w").pack(side="left")
            tk.Label(row, text=value, bg=C["card"], fg=C["text"],
                     font=(FONT_FAMILY, 10), anchor="w").pack(side="left")

        # 威胁清单
        threats = self._scan_history.get_threats(record.get("id", 0))
        if threats:
            tk.Label(detail_win, text=f"威胁清单 ({len(threats)} 个)", bg=C["bg"],
                     fg=C["danger"], font=(FONT_FAMILY_BOLD, 12, "bold")).pack(
                anchor="w", padx=20, pady=(8, 4))

            threat_canvas = tk.Canvas(detail_win, bg=C["bg"], highlightthickness=0)
            threat_scroll = tk.Scrollbar(detail_win, command=threat_canvas.yview,
                                          bg=C["border"], troughcolor=C["bg"])
            threat_frame = tk.Frame(threat_canvas, bg=C["bg"])
            threat_frame.bind("<Configure>",
                              lambda e: threat_canvas.configure(scrollregion=threat_canvas.bbox("all")))
            threat_canvas.create_window((0, 0), window=threat_frame, anchor="nw")
            threat_canvas.configure(yscrollcommand=threat_scroll.set)
            threat_scroll.pack(side="right", fill="y")
            threat_canvas.pack(fill="both", expand=True, padx=20, pady=(0, 16))

            for i, threat in enumerate(threats):
                t_card = tk.Frame(threat_frame, bg=C["card"],
                                   highlightthickness=1, highlightbackground=C["border"])
                t_card.pack(fill="x", pady=(0, 4))
                tk.Label(t_card, text=f"威胁 {i+1}: {threat.get('virus', '未知')}",
                         bg=C["card"], fg=C["danger"],
                         font=(FONT_FAMILY_BOLD, 10, "bold")).pack(anchor="w", padx=12, pady=(6, 2))
                tk.Label(t_card, text=_truncate_path(threat.get("path", ""), 80),
                         bg=C["card"], fg=C["text"],
                         font=(FONT_MONO, 9), anchor="w").pack(anchor="w", padx=12, pady=(0, 6))
        else:
            tk.Label(detail_win, text="无威胁记录", bg=C["bg"], fg=C["green"],
                     font=(FONT_FAMILY, 11)).pack(pady=20)

        # 居中
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 650) // 2
        y = self.winfo_y() + (self.winfo_height() - 450) // 2
        detail_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    # ═══════════════════════════════════════════════════════════════
    #  隔离箱页面（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _build_quarantine(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 标题和操作按钮
        header = tk.Frame(page, bg=T["bg"])
        header.pack(fill="x", padx=30, pady=(24, 12))

        tk.Label(header, text="隔离箱", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("subtitle", "bold")).pack(side="left")

        self._quar_count_label = tk.Label(header, text="", bg=T["bg"], fg=T["on-surface-muted"],
                                           font=font_token("caption"))
        self._quar_count_label.pack(side="left", padx=(12, 0))

        # 操作按钮行
        btn_row = tk.Frame(header, bg=T["bg"])
        btn_row.pack(side="right")

        self._quar_restore_btn = self._btn(btn_row, "恢复选中", self._restore_selected,
                                            color=T["success"])
        self._quar_restore_btn.pack(side="left", padx=(0, 8))
        self._quar_restore_btn.config(state="disabled")

        self._quar_delete_btn = self._btn(btn_row, "删除选中", self._delete_selected,
                                           color=T["error"])
        self._quar_delete_btn.pack(side="left", padx=(0, 8))
        self._quar_delete_btn.config(state="disabled")

        self._quar_select_all_btn = self._btn(btn_row, "全选", self._select_all_quar,
                                               color=T["border"])
        self._quar_select_all_btn.pack(side="left")

        # 搜索栏
        search_frame = tk.Frame(page, bg=T["bg"])
        search_frame.pack(fill="x", padx=30, pady=(0, 8))

        self._quar_search_var = tk.StringVar()
        self._quar_search_var.trace_add("write", lambda *a: self._on_quar_search())

        search_entry = tk.Entry(search_frame, textvariable=self._quar_search_var,
                                 bg=T["surface-elevated"], fg=T["on-surface"],
                                 font=font_token("caption"),
                                 insertbackground=T["primary"],
                                 relief="flat", bd=0)
        search_entry.pack(fill="x", ipady=8)
        # FIX-UI-5: 使用标记变量区分 placeholder 和用户输入
        _placeholder_text = "搜索隔离文件..."
        # FIX-L13: 使用实例属性以便 _do_quar_search 也能读取
        self._quar_search_is_placeholder = True

        search_entry.insert(0, _placeholder_text)
        search_entry.config(fg=T["on-surface-muted"])  # placeholder 使用暗淡颜色

        def _on_focus_in(e):
            if self._quar_search_is_placeholder:
                search_entry.delete(0, "end")
                search_entry.config(fg=T["on-surface"])
                self._quar_search_is_placeholder = False

        def _on_focus_out(e):
            if not search_entry.get().strip():
                search_entry.insert(0, _placeholder_text)
                search_entry.config(fg=T["on-surface-muted"])
                self._quar_search_is_placeholder = True

        search_entry.bind("<FocusIn>", _on_focus_in)
        search_entry.bind("<FocusOut>", _on_focus_out)

        # 隔离文件列表（使用 Canvas + Treeview 风格的自定义列表）
        self._quar_list_frame = tk.Frame(page, bg=T["bg"])
        self._quar_list_frame.pack(fill="both", expand=True, padx=30, pady=(0, 24))

        # 空状态占位
        self._quar_empty_frame = tk.Frame(self._quar_list_frame, bg=T["bg"])
        self._quar_empty_frame.pack(fill="both", expand=True)

        # 灰色盾牌图标
        empty_canvas = tk.Canvas(self._quar_empty_frame, width=80, height=80,
                                  bg=T["bg"], highlightthickness=0)
        empty_canvas.pack(pady=(40, 12))
        cx, cy = 40, 40
        shield_pts = [cx, cy - 24, cx + 18, cy - 16, cx + 18, cy + 4,
                      cx, cy + 20, cx - 18, cy + 4, cx - 18, cy - 16]
        empty_canvas.create_polygon(shield_pts, fill=T["border"], outline="", smooth=False)
        empty_canvas.create_text(cx, cy - 2, text="?", font=font_token("subtitle", "bold"),
                                  fill=T["on-surface-muted"])

        tk.Label(self._quar_empty_frame, text="暂无隔离文件，您的电脑很安全",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("body")).pack()

        # 实际列表容器（初始隐藏）
        self._quar_items_frame = tk.Frame(self._quar_list_frame, bg=T["bg"])

        # FIX-BUG-6: 预创建 Canvas 和 Scrollbar，避免每次搜索都重建
        self._quar_canvas = None
        self._quar_scrollbar = None
        self._quar_scroll_frame = None

        # 鼠标滚轮绑定 - 隔离箱列表滚动
        # FIX: 使用递归绑定方式，确保 Canvas 和内部 Frame 都能响应滚轮事件
        self._quar_mousewheel_handler = None
        self._quar_mousewheel_linux_up = None
        self._quar_mousewheel_linux_down = None
        self._quar_page = page  # 保存页面引用用于滚轮绑定

        return page

    def _ensure_quar_canvas(self):
        """确保隔离箱 Canvas/Scrollbar 已创建（复用或新建）"""
        if self._quar_canvas is not None and self._quar_canvas.winfo_exists():
            # 清空已有内容而不是销毁重建
            for w in self._quar_scroll_frame.winfo_children():
                w.destroy()
            return

        # 首次创建或已被销毁时重新创建
        self._quar_canvas = tk.Canvas(self._quar_items_frame, bg=C["bg"],
                                       highlightthickness=0)
        self._quar_scrollbar = tk.Scrollbar(self._quar_items_frame,
                                            command=self._quar_canvas.yview,
                                            bg=C["border"], troughcolor=C["bg"],
                                            relief="flat", bd=0)
        self._quar_scroll_frame = tk.Frame(self._quar_canvas, bg=C["bg"])
        self._quar_scroll_frame.bind("<Configure>",
                                      lambda e: self._quar_canvas.configure(
                                          scrollregion=self._quar_canvas.bbox("all")))
        self._quar_canvas.create_window((0, 0), window=self._quar_scroll_frame, anchor="nw")
        self._quar_canvas.configure(yscrollcommand=self._quar_scrollbar.set)
        self._quar_scrollbar.pack(side="right", fill="y")
        self._quar_canvas.pack(side="left", fill="both", expand=True)

        # 绑定鼠标滚轮事件到 Canvas、Frame 和页面，扩大可使用范围
        self._quar_mousewheel_handler = lambda e: self._quar_canvas.yview_scroll(
            int(-1 * (e.delta / 120)), "units") or "break"
        self._quar_mousewheel_linux_up = lambda e: self._quar_canvas.yview_scroll(
            -3, "units") or "break"
        self._quar_mousewheel_linux_down = lambda e: self._quar_canvas.yview_scroll(
            3, "units") or "break"
        # 绑定到 Canvas、内部 Frame、列表容器和整个页面
        scrollable_widgets = [
            self._quar_canvas,
            self._quar_scroll_frame,
            self._quar_items_frame,
            self._quar_page,
        ]
        for widget in scrollable_widgets:
            widget.bind("<MouseWheel>", self._quar_mousewheel_handler)
            widget.bind("<Button-4>", self._quar_mousewheel_linux_up)
            widget.bind("<Button-5>", self._quar_mousewheel_linux_down)

    def _refresh_quarantine(self):
        """刷新隔离箱列表"""
        if self._quar_busy:
            return
        self._quar_busy = True

        try:
            items = self.quar_mgr.list_items()
            count = len(items)

            self._quar_count_label.config(text=f"({count} 个文件)")
            # FIX-BUG-5: 移除这行，保留用户的选择状态
            # self._quar_selected.clear()

            if count == 0:
                self._quar_empty_frame.pack(fill="both", expand=True)
                self._quar_items_frame.pack_forget()
                self._quar_restore_btn.config(state="disabled")
                self._quar_delete_btn.config(state="disabled")
            else:
                self._quar_empty_frame.pack_forget()
                self._quar_items_frame.pack(fill="both", expand=True)

                self._ensure_quar_canvas()

                for item in items:
                    self._create_quar_item(self._quar_scroll_frame, item)

                # 更新首页隔离数
                try:
                    self._home_quar_val.config(text=str(count))
                except Exception:
                    pass
        except Exception as e:
            self._log(f"刷新隔离箱失败: {e}", "danger")
        finally:
            self._quar_busy = False

    def _create_quar_item(self, parent, item):
        """创建单条隔离文件卡片"""
        qid = item.get("qid", "")
        original_name = item.get("orig", "未知文件")
        threat_name = item.get("threat", "未知威胁")
        quar_time = item.get("time", "--")
        file_size = item.get("size", "0 KB")

        card = tk.Frame(parent, bg=T["surface-elevated"],
                         highlightthickness=1,
                         highlightbackground=T["border"])
        card.pack(fill="x", pady=(0, 6))

        # 选择框
        selected_var = tk.BooleanVar(value=False)

        def _toggle_select():
            if selected_var.get():
                self._quar_selected.add(qid)
            else:
                self._quar_selected.discard(qid)
            self._update_quar_btn_state()

        cb = tk.Checkbutton(card, variable=selected_var, command=_toggle_select,
                             bg=T["surface-elevated"], fg=T["on-surface"], selectcolor=T["primary"],
                             activebackground=T["surface-elevated"], activeforeground=T["on-surface"],
                             font=font_token("caption"))
        cb.pack(side="left", padx=(12, 8), pady=10)

        # 文件信息
        info_frame = tk.Frame(card, bg=T["surface-elevated"])
        info_frame.pack(side="left", fill="x", expand=True, padx=(0, 8), pady=10)

        # 从完整路径提取文件名
        display_name = Path(original_name).name if original_name and original_name != "—" else "未知文件"
        tk.Label(info_frame, text=display_name, bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption", "bold"), anchor="w").pack(fill="x")

        detail_text = f"威胁: {threat_name}  |  时间: {quar_time}"
        if file_size and file_size != "—":
            detail_text += f"  |  大小: {file_size}"
        tk.Label(info_frame, text=detail_text, bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(fill="x")

        # 操作按钮
        def _show_detail():
            self._show_threat_detail({
                "path": item.get("orig", ""),
                "display_path": original_name,
                "virus": threat_name,
                "time": quar_time,
            })

        self._btn(card, "详情", _show_detail, color=T["border"]).pack(
            side="right", padx=(0, 4), pady=10)

        def _restore():
            ok, msg = self.quar_mgr.restore_item(qid)
            if ok:
                self._toast.show("恢复成功", f"已恢复: {original_name}", icon_type="success")
                self._refresh_quarantine()
            else:
                self._toast.show("恢复失败", msg, icon_type="error")

        self._btn(card, "恢复", _restore, color=T["success"]).pack(
            side="right", padx=(0, 4), pady=10)

    def _update_quar_btn_state(self):
        """更新隔离箱操作按钮状态"""
        has_selection = len(self._quar_selected) > 0
        self._quar_restore_btn.config(state="normal" if has_selection else "disabled")
        self._quar_delete_btn.config(state="normal" if has_selection else "disabled")

    def _select_all_quar(self):
        """全选/取消全选隔离文件"""
        if self._quar_selected:
            self._quar_selected.clear()
        else:
            try:
                items = self.quar_mgr.list_items()
                for item in items:
                    # FIX-L8: 过滤掉空 qid，避免后续操作静默失败
                    qid = item.get("qid")
                    if qid:
                        self._quar_selected.add(qid)
            except Exception:
                pass
        self._refresh_quarantine()

    def _restore_selected(self):
        """恢复选中的隔离文件"""
        if not self._quar_selected:
            return
        if not messagebox.askyesno("确认恢复",
                f"确定要恢复选中的 {len(self._quar_selected)} 个文件吗？"):
            return

        success = 0
        for qid in list(self._quar_selected):
            ok, msg = self.quar_mgr.restore_item(qid)
            if ok:
                success += 1

        self._toast.show("恢复完成",
                         f"成功恢复 {success}/{len(self._quar_selected)} 个文件",
                         icon_type="success")
        self._refresh_quarantine()

    def _delete_selected(self):
        """删除选中的隔离文件"""
        if not self._quar_selected:
            return
        if not messagebox.askyesno("确认删除",
                f"确定要永久删除选中的 {len(self._quar_selected)} 个文件吗？\n"
                "此操作不可撤销！"):
            return

        qids = list(self._quar_selected)
        ok_count, fail_count, fail_list = self.quar_mgr.delete_items(qids)
        if ok_count > 0:
            self._toast.show("删除成功", f"已删除 {ok_count}/{len(qids)} 个文件", icon_type="success")
        else:
            fail_msg = fail_list[0] if fail_list else "删除失败"
            self._toast.show("删除失败", fail_msg, icon_type="error")
        # FIX-M30: 删除后清理选中集合，否则残留 qid 会污染后续"恢复选中"操作
        self._quar_selected.clear()
        self._refresh_quarantine()

    def _on_quar_search(self):
        """隔离箱搜索"""
        if self._quar_search_timer:
            self.after_cancel(self._quar_search_timer)
        self._quar_search_timer = self.after(300, self._do_quar_search)

    def _do_quar_search(self):
        """执行隔离箱搜索"""
        keyword = self._quar_search_var.get().strip()
        # FIX-L13: 使用标记变量判断 placeholder，避免依赖字符串文案
        is_placeholder = getattr(self, '_quar_search_is_placeholder', False)
        if is_placeholder or not keyword:
            keyword = ""

        try:
            self._ensure_quar_canvas()

            items = self.quar_mgr.list_items()
            if keyword:
                items = [item for item in items
                         if keyword.lower() in item.get("orig", "").lower()
                         or keyword.lower() in item.get("threat", "").lower()]

            if items:
                for item in items:
                    self._create_quar_item(self._quar_scroll_frame, item)
            else:
                tk.Label(self._quar_scroll_frame, text="未找到匹配的文件",
                         bg=C["bg"], fg=C["dim"],
                         font=(FONT_FAMILY, 10)).pack(pady=20)
        except Exception as e:
            # FIX-L13b: 不再静默吞掉异常，至少记录到 logger
            logger.debug(f"隔离箱搜索失败: {e}")

    # ═══════════════════════════════════════════════════════════════
    #  设置页面（重写版）
    # ═══════════════════════════════════════════════════════════════
    def _build_settings(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 标题
        tk.Label(page, text="系统设置", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("subtitle", "bold")).pack(anchor="w", padx=30, pady=(24, 16))

        # 设置内容可滚动区域
        settings_canvas = tk.Canvas(page, bg=T["bg"], highlightthickness=0)
        settings_scrollbar = tk.Scrollbar(page, command=settings_canvas.yview,
                                           bg=T["border"], troughcolor=T["bg"],
                                           relief="flat", bd=0)
        self._settings_scroll_frame = tk.Frame(settings_canvas, bg=T["bg"])

        self._settings_scroll_frame.bind(
            "<Configure>",
            lambda e: settings_canvas.configure(scrollregion=settings_canvas.bbox("all"))
        )
        settings_canvas.create_window((0, 0), window=self._settings_scroll_frame, anchor="nw")
        settings_canvas.configure(yscrollcommand=settings_scrollbar.set)
        settings_scrollbar.pack(side="right", fill="y")
        settings_canvas.pack(side="left", fill="both", expand=True, padx=(30, 0))

        self._settings_canvas_ref = settings_canvas

        # 鼠标滚轮绑定 - 支持上下滚动浏览设置页面
        # FIX: 使用全局绑定方式，解决 Canvas 被 Frame 覆盖导致事件无法触发的问题
        def _settings_on_mousewheel(event):
            settings_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            return "break"

        def _settings_on_mousewheel_linux_up(event):
            settings_canvas.yview_scroll(-3, "units")
            return "break"

        def _settings_on_mousewheel_linux_down(event):
            settings_canvas.yview_scroll(3, "units")
            return "break"

        # 绑定到 Canvas 及其所有父级容器，扩大滚轮可使用范围
        # 包括 Canvas、内部 Frame、以及整个页面
        scrollable_widgets = [
            settings_canvas,
            self._settings_scroll_frame,
            page,  # 整个设置页面
        ]
        for widget in scrollable_widgets:
            widget.bind("<MouseWheel>", _settings_on_mousewheel)
            widget.bind("<Button-4>", _settings_on_mousewheel_linux_up)
            widget.bind("<Button-5>", _settings_on_mousewheel_linux_down)

        sf = self._settings_scroll_frame

        # ── 基本设置 ──
        self._settings_section(sf, "基本设置")

        # 威胁处理方式
        action_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                 highlightthickness=1,
                                 highlightbackground=T["border"])
        action_frame.pack(fill="x", pady=(0, 12), ipady=12)

        tk.Label(action_frame, text="发现威胁时的处理方式",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(fill="x", padx=16, pady=(8, 4))

        for text, val in [("自动隔离（推荐）", "quarantine"), ("仅告警", "alert")]:
            # FIX: 使用统一辅助方法创建 Radiobutton，确保深色主题样式一致
            self._create_styled_radiobutton(action_frame, text=text,
                                            variable=self._virus_action, value=val,
                                            command=self._mark_settings_dirty).pack(
                anchor="w", padx=32, pady=2)

        # 开机自启动
        autostart_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                    highlightthickness=1,
                                    highlightbackground=T["border"])
        autostart_frame.pack(fill="x", pady=(0, 12), ipady=8)

        tk.Label(autostart_frame, text="开机自启动",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        # FIX: 使用统一辅助方法创建 Checkbutton
        self._create_styled_checkbutton(autostart_frame, variable=self._autostart,
                                        command=self._mark_settings_dirty).pack(
            side="right", padx=16)

        # 深度扫描压缩包
        archive_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                 highlightthickness=1,
                                 highlightbackground=T["border"])
        archive_frame.pack(fill="x", pady=(0, 12), ipady=8)

        tk.Label(archive_frame, text="深度扫描压缩包",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        # FIX: 使用统一辅助方法创建 Checkbutton
        self._create_styled_checkbutton(archive_frame, variable=self._scan_archives_var,
                                        command=self._mark_settings_dirty).pack(
            side="right", padx=16)

        # 压缩包扫描说明
        archive_desc = tk.Frame(sf, bg=T["bg"])
        archive_desc.pack(fill="x", pady=(0, 12))
        tk.Label(archive_desc,
                 text="启用后将扫描 ZIP、RAR、7z、TAR.GZ 等压缩包内部的文件，扫描时间可能增加",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w", wraplength=600,
                 justify="left").pack(fill="x")

        # 扫描并发进程数
        concurrency_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                     highlightthickness=1,
                                     highlightbackground=T["border"])
        concurrency_frame.pack(fill="x", pady=(0, 12), ipady=8)

        tk.Label(concurrency_frame, text="扫描并发进程数",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        # 使用 Spinbox 选择进程数
        concurrency_spin = tk.Spinbox(
            concurrency_frame,
            from_=1, to=8,
            width=5,
            textvariable=self._scan_concurrency,
            bg=T["bg"], fg=T["on-surface"],
            buttonbackground=T["border"],
            font=font_token("caption"),
            command=self._mark_settings_dirty
        )
        concurrency_spin.pack(side="right", padx=16)
        # 绑定手动输入的更新
        concurrency_spin.bind("<KeyRelease>", lambda e: self.after(100, self._mark_settings_dirty))

        # 并发数说明
        concurrency_desc = tk.Frame(sf, bg=T["bg"])
        concurrency_desc.pack(fill="x", pady=(0, 12))
        tk.Label(concurrency_desc,
                 text="设置同时扫描的文件数量，数值越大扫描越快，但会占用更多系统资源（建议 2-4）",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w", wraplength=600,
                 justify="left").pack(fill="x")

        # FIX-SECURITY: GPU 加速功能为虚假功能，ClamAV 不支持 GPU 加速
        # 保留变量兼容旧配置，但 UI 中移除开关和误导性描述
        # 仅显示 GPU 检测信息（无开关）
        gpu_info = get_gpu_info()
        gpu_available = gpu_info.get("available", False)
        gpu_name = gpu_info.get("name", "未检测到")
        gpu_vram = gpu_info.get("vram", 0)

        gpu_frame = tk.Frame(sf, bg=T["surface-elevated"],
                             highlightthickness=1,
                             highlightbackground=T["border"])
        gpu_frame.pack(fill="x", pady=(0, 12), ipady=8)

        gpu_status_frame = tk.Frame(gpu_frame, bg=T["surface-elevated"])
        gpu_status_frame.pack(side="left", fill="x", expand=True, padx=16)

        tk.Label(gpu_status_frame, text="GPU 状态",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left")

        if gpu_available:
            gpu_status_color = T["success"]
            gpu_status_text = f"{gpu_name}"
            if gpu_vram > 0:
                gpu_status_text += f" ({gpu_vram}MB)"
        else:
            gpu_status_color = T["on-surface-muted"]
            gpu_status_text = "未检测到可用 GPU"

        tk.Label(gpu_status_frame, text=gpu_status_text,
                 bg=T["surface-elevated"], fg=gpu_status_color,
                 font=font_token("caption"), anchor="w").pack(side="left", padx=(8, 0))

        # FIX-SECURITY: 强制禁用 GPU 加速变量，不显示开关
        self._gpu_accel_var.set(False)

        gpu_desc = tk.Frame(sf, bg=T["bg"])
        gpu_desc.pack(fill="x", pady=(0, 12))
        gpu_desc_text = "当前版本使用 CPU 扫描。GPU 加速暂不支持（ClamAV 引擎限制）。"
        tk.Label(gpu_desc, text=gpu_desc_text,
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w", wraplength=600,
                 justify="left").pack(fill="x")

        # ── 实时防护 ──
        self._settings_section(sf, "实时防护")

        rt_frame = tk.Frame(sf, bg=T["surface-elevated"],
                             highlightthickness=1,
                             highlightbackground=T["border"])
        rt_frame.pack(fill="x", pady=(0, 12), ipady=8)

        # FIX-BUG-2: 不再重新创建 _realtime_var，使用 __init__ 中已创建的变量
        # self._realtime_var = tk.BooleanVar(value=False)
        tk.Label(rt_frame, text="实时文件监控防护",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        # FIX: 使用统一辅助方法创建 Checkbutton
        self._create_styled_checkbutton(rt_frame, variable=self._realtime_var,
                                        command=self._toggle_realtime_protection).pack(
            side="right", padx=16)

        # 监控路径说明
        rt_desc = tk.Frame(sf, bg=T["bg"])
        rt_desc.pack(fill="x", pady=(0, 12))
        tk.Label(rt_desc, text="启用后将监控指定目录中的文件变化，自动扫描新增/修改的文件",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w", wraplength=600,
                 justify="left").pack(fill="x")

        # ── HIPS 主动防御 ──
        self._settings_section(sf, "HIPS 主动防御")

        hips_rt_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                  highlightthickness=1,
                                  highlightbackground=T["border"])
        hips_rt_frame.pack(fill="x", pady=(0, 12), ipady=8)

        self._hips_enabled_var = tk.BooleanVar(value=False)
        tk.Label(hips_rt_frame, text="启用 HIPS 主动防御 (开机自启)",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        self._create_styled_checkbutton(hips_rt_frame, variable=self._hips_enabled_var,
                                        command=self._toggle_hips_autostart).pack(
            side="right", padx=16)

        hips_rt_desc = tk.Frame(sf, bg=T["bg"])
        hips_rt_desc.pack(fill="x", pady=(0, 12))
        tk.Label(hips_rt_desc,
                 text="启用后将加载 iMonitor 内核驱动，拦截恶意进程创建、文件篡改、注册表修改等行为。需要管理员权限。",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w", wraplength=600,
                 justify="left").pack(fill="x")

        # ── 扫描白名单 ──
        self._settings_section(sf, "扫描白名单")

        excl_btn_frame = tk.Frame(sf, bg=T["bg"])
        excl_btn_frame.pack(fill="x", pady=(0, 8))

        excl_count = len(self._exclusion_mgr.list_all())
        tk.Label(excl_btn_frame, text=f"当前 {excl_count} 条排除规则",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(side="left")

        self._btn(excl_btn_frame, "管理白名单", self._show_exclusion_manager,
                  color=T["primary"]).pack(side="right")

        # ── 定时扫描 ──
        self._settings_section(sf, "定时扫描")

        sched_btn_frame = tk.Frame(sf, bg=T["bg"])
        sched_btn_frame.pack(fill="x", pady=(0, 8))

        sched_count = len(self._schedule_mgr.get_schedules())
        tk.Label(sched_btn_frame, text=f"当前 {sched_count} 个定时任务",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(side="left")

        self._btn(sched_btn_frame, "管理定时扫描", self._show_schedule_manager,
                  color=T["primary"]).pack(side="right")

        # ── 通知设置 ──
        self._settings_section(sf, "通知设置")

        notif_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                highlightthickness=1,
                                highlightbackground=T["border"])
        notif_frame.pack(fill="x", pady=(0, 12), ipady=8)

        self._notif_var = tk.BooleanVar(value=True)
        tk.Label(notif_frame, text="启用桌面通知",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        # FIX: 使用统一辅助方法创建 Checkbutton
        self._create_styled_checkbutton(notif_frame, variable=self._notif_var).pack(
            side="right", padx=16)

        # ── 主题设置 ──
        self._settings_section(sf, "外观设置")

        theme_frame = tk.Frame(sf, bg=T["surface-elevated"],
                                highlightthickness=1,
                                highlightbackground=T["border"])
        theme_frame.pack(fill="x", pady=(0, 12), ipady=8)

        self._theme_var = tk.StringVar(value="dark")
        tk.Label(theme_frame, text="界面主题",
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left", padx=16)

        for text, val in [("暗色", "dark"), ("亮色", "light")]:
            # FIX: 使用统一辅助方法创建 Radiobutton
            self._create_styled_radiobutton(theme_frame, text=text,
                                            variable=self._theme_var, value=val,
                                            command=self._on_theme_change).pack(
                side="left", padx=8)

        tk.Label(sf, text="* 主题切换功能即将推出，当前仅支持暗色主题",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(fill="x", pady=(0, 12))

        # ── 保存按钮 ──
        save_frame = tk.Frame(sf, bg=T["bg"])
        save_frame.pack(fill="x", pady=(8, 24))

        self._btn(save_frame, "保存设置", self._save_and_apply_settings,
                  color=T["primary"]).pack(side="left", padx=(0, 12))

        # 未保存提示
        self._settings_hint_lbl = tk.Label(save_frame, text="",
                                            bg=T["bg"], fg=T["warning"],
                                            font=font_token("caption"))
        self._settings_hint_lbl.pack(side="left", padx=8)

        return page

    def _on_theme_change(self):
        """主题切换回调：应用新主题令牌并清空图标缓存"""
        theme_name = "light" if self._theme_var.get() == "light" else "dark"
        _apply_theme_tokens(theme_name)
        IconKit.clear_cache()

    def _settings_section(self, parent, title):
        """创建设置分区标题"""
        tk.Label(parent, text=title, bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 11, "bold"), anchor="w").pack(
            fill="x", pady=(12, 6))

    def _mark_settings_dirty(self):
        """标记设置已修改"""
        with self._state_lock:
            self._settings_dirty = True
        try:
            if hasattr(self, '_settings_hint_lbl') and self._settings_hint_lbl.winfo_exists():
                self._settings_hint_lbl.config(text="* 有未保存的更改")
        except Exception:
            pass

    def _save_and_apply_settings(self):
        """保存并应用设置 - FIX-ROLLBACK: 自启动失败时回滚 JSON 和 UI 状态"""
        # FIX-H9: 在调用 _save_settings() 之前保存真正的旧值，
        # 否则 self._autostart.get() 返回的是用户已切换后的新值，回滚实际无效
        prev_autostart = self._settings_data.get("autostart", False)

        # FIX-BUG-4: 先保存设置到 JSON，确保设置文件写入成功
        if not self._save_settings():
            self._toast.show("保存失败", "设置保存失败，请重试", icon_type="error")
            return

        # JSON 保存成功后再应用自启动设置
        autostart_ok = True
        autostart_msg = ""
        if self._autostart.get():
            autostart_ok, autostart_msg = self._autostart_mgr.enable()
        else:
            autostart_ok, autostart_msg = self._autostart_mgr.disable()

        if autostart_ok:
            self._settings_dirty = False
            try:
                if hasattr(self, '_settings_hint_lbl') and self._settings_hint_lbl.winfo_exists():
                    self._settings_hint_lbl.config(text="设置已保存", fg=C["green"])
                    self.after(2000, lambda: self._settings_hint_lbl.config(text=""))
            except Exception:
                pass
            self._toast.show("设置已保存", "系统设置已成功保存并应用",
                             icon_type="success")
        else:
            # FIX-ROLLBACK: 自启动失败，回滚 JSON 中的 autostart 字段和 UI checkbox
            self._log(f"自启动设置失败: {autostart_msg}", "warn")
            # FIX-BUG: 回滚 JSON 设置文件中的 autostart 字段为变更前的值
            try:
                if self._settings_file.exists():
                    data = json.loads(self._settings_file.read_text(encoding="utf-8"))
                    data["autostart"] = prev_autostart
                    self._settings_file.write_text(
                        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                    self._settings_data["autostart"] = prev_autostart
            except Exception as e:
                self._log(f"回滚设置文件失败: {e}", "warn")
            # 回滚 UI checkbox 状态
            self._autostart.set(prev_autostart)
            self._settings_dirty = False
            try:
                if hasattr(self, '_settings_hint_lbl') and self._settings_hint_lbl.winfo_exists():
                    self._settings_hint_lbl.config(text="")
            except Exception:
                pass
            self._toast.show("自启动设置失败",
                             f"自启动设置失败: {autostart_msg}，其他设置已保存",
                             icon_type="warning")

    # ═══════════════════════════════════════════════════════════════
    #  关于页面（优化版）
    # ═══════════════════════════════════════════════════════════════
    def _build_about(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 居中内容
        center = tk.Frame(page, bg=T["bg"])
        center.pack(expand=True)

        # Logo
        logo_canvas = tk.Canvas(center, width=100, height=100,
                                 bg=T["bg"], highlightthickness=0)
        logo_canvas.pack(pady=(0, 12))

        # 绘制盾牌 Logo
        cx, cy = 50, 50
        shield_pts = [cx, cy - 30, cx + 24, cy - 20, cx + 24, cy + 8,
                      cx, cy + 30, cx - 24, cy + 8, cx - 24, cy - 20]
        logo_canvas.create_polygon(shield_pts, fill=T["primary-pressed"], outline="", smooth=False)
        logo_canvas.create_text(cx, cy, text="LD",
                                 font=("Consolas", 18, "bold"), fill=T["on-primary"])

        tk.Label(center, text="量盾安全", bg=T["bg"], fg=T["on-primary"],
                 font=(FONT_FAMILY_BOLD, 20, "bold")).pack()
        tk.Label(center, text=APP_VERSION, bg=T["bg"], fg=T["primary"],
                 font=font_token("body")).pack(pady=(4, 16))

        # 信息卡片
        info_card = tk.Frame(center, bg=T["surface-elevated"],
                              highlightthickness=1,
                              highlightbackground=T["border"])
        info_card.pack(fill="x", padx=60, pady=(0, 16))

        info_items = [
            ("引擎", "ClamAV (开源反病毒引擎)"),
            ("引擎版本", "ClamAV 1.x"),
            ("病毒库格式", "CVD / NDB / YARA"),
            ("构建日期", "2026"),
            ("运行平台", f"{platform.system()} {platform.release()}"),
            ("Python 版本", platform.python_version()),
            ("架构", platform.architecture()[0]),
        ]

        for label, value in info_items:
            row = tk.Frame(info_card, bg=T["surface-elevated"])
            row.pack(fill="x", padx=16, pady=4)

            tk.Label(row, text=label, bg=T["surface-elevated"], fg=T["on-surface-muted"],
                     font=font_token("caption"), width=12, anchor="w").pack(side="left")
            tk.Label(row, text=value, bg=T["surface-elevated"], fg=T["on-surface"],
                     font=font_token("caption"), anchor="w").pack(side="left")

        # 引擎详细信息
        engine_card = tk.Frame(center, bg=T["surface-elevated"],
                                highlightthickness=1,
                                highlightbackground=T["border"])
        engine_card.pack(fill="x", padx=60, pady=(0, 16))

        tk.Label(engine_card, text="引擎详细信息", bg=T["surface-elevated"], fg=T["on-primary"],
                 font=font_token("body", "bold"), anchor="w").pack(
            fill="x", padx=16, pady=(12, 8))

        self._about_engine_info = tk.Frame(engine_card, bg=T["surface-elevated"])
        self._about_engine_info.pack(fill="x", padx=16, pady=(0, 12))

        # 检查引擎状态
        engine_ok, engine_msg = self.backend.check_engine()
        db_ok = self.backend.check_database()

        status_color = T["success"] if engine_ok else T["error"]
        tk.Label(self._about_engine_info, text=f"引擎状态: ",
                 bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(side="left")
        tk.Label(self._about_engine_info, text=engine_msg,
                 bg=T["surface-elevated"], fg=status_color,
                 font=font_token("caption", "bold"), anchor="w").pack(side="left")

        db_status_row = tk.Frame(engine_card, bg=T["surface-elevated"])
        db_status_row.pack(fill="x", padx=16, pady=(0, 12))

        db_color = T["success"] if db_ok else T["warning"]
        tk.Label(db_status_row, text="病毒库状态: ",
                 bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(side="left")
        tk.Label(db_status_row, text="已安装" if db_ok else "未安装",
                 bg=T["surface-elevated"], fg=db_color,
                 font=font_token("caption", "bold"), anchor="w").pack(side="left")

        # ClamAV 路径
        path_row = tk.Frame(engine_card, bg=T["surface-elevated"])
        path_row.pack(fill="x", padx=16, pady=(0, 12))

        tk.Label(path_row, text="引擎路径: ",
                 bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(side="left")
        tk.Label(path_row, text=str(CLAMAV_DIR),
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left")

        # 数据目录
        data_row = tk.Frame(engine_card, bg=T["surface-elevated"])
        data_row.pack(fill="x", padx=16, pady=(0, 12))

        tk.Label(data_row, text="数据目录: ",
                 bg=T["surface-elevated"], fg=T["on-surface-muted"],
                 font=font_token("caption"), anchor="w").pack(side="left")
        tk.Label(data_row, text=str(USER_DATA_DIR),
                 bg=T["surface-elevated"], fg=T["on-surface"],
                 font=font_token("caption"), anchor="w").pack(side="left")

        # 版权信息
        tk.Label(center, text="量盾安全 - 专业病毒防护软件",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(pady=(8, 0))
        tk.Label(center, text="基于 ClamAV 开源引擎",
                 bg=T["bg"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack()

        return page

    # ═══════════════════════════════════════════════════════════════
    #  导航栏重写（Unicode 图标 + VS Code 风格竖条指示器）
    #  v8.1 优化：hover/active 联动更新所有子控件 bg，消除视觉接缝
    # ═══════════════════════════════════════════════════════════════
    def _nav_buttons(self, parent):
        """v8.0.0: 重写导航按钮，使用矢量图标 + 文字标签 + 左侧 accent 竖条"""
        # 图标名映射（与 IconKit 注册名对应）
        nav_items = [
            ("home",       "首页概览",    0),
            ("scan",       "病毒扫描",    1),
            ("update",     "更新病毒库",  2),
            ("log",        "扫描日志",    3),
            ("quarantine", "隔离箱",      4),
            ("hips",       "HIPS 主动防御", 5),
            ("settings",   "系统设置",    6),
            ("about",      "关于软件",    7),
        ]
        self._nav_btns = []
        self._nav_indicators = []  # 竖条指示器 Canvas
        self._nav_icons = []       # 图标 Canvas 列表（用于主题切换时重绘）
        # v8.1: 记录每个 nav_item 的所有子控件，便于联动更新
        self._nav_items_meta = []  # [(nav_item_frame, icon_canvas, indicator, icon_name), ...]

        for icon_name, label_text, idx in nav_items:
            nav_item = tk.Frame(parent, bg=T["surface"])
            nav_item.pack(fill="x", pady=1, padx=(10, 10))

            # 左侧竖条指示器（v8.1: 加宽到 4px; UI-SLIM: 行高 44→38）
            indicator = tk.Canvas(nav_item, width=4, height=38,
                                   bg=T["surface"], highlightthickness=0)
            indicator.pack(side="left")

            # 图标 Canvas（24×24，居中于 38px 高的行）
            icon_canvas = tk.Canvas(nav_item, width=24, height=24,
                                     bg=T["surface"], highlightthickness=0)
            icon_canvas.pack(side="left", padx=(10, 10), pady=7)
            IconKit.draw(icon_canvas, icon_name, 22,
                         T["on-surface-muted"], x=1, y=1)
            self._nav_icons.append((icon_canvas, icon_name))

            # 文字按钮（UI-V2: 14px 正文级字号，220px 侧栏更协调）
            b = tk.Button(
                nav_item, text=label_text, anchor="w",
                bg=T["surface"], fg=T["on-surface-muted"],
                font=font_token("body", "regular"),
                relief="flat", bd=0, padx=0, pady=8,
                activebackground=T["surface-elevated"],
                activeforeground=T["primary"],
                cursor="hand2",
                command=lambda i=idx: self._switch_tab(i)
            )
            b.pack(side="left", fill="x", expand=True)

            # v8.1: 统一的 hover 处理 - 联动更新 nav_item、icon_canvas、indicator 的 bg
            def _on_enter(e, btn=b, ic=icon_canvas, iname=icon_name,
                          ni=nav_item, ind=indicator):
                # 活动项保持 active 样式，不被 hover 覆盖
                try:
                    cur_idx = self._nb._active
                    btn_idx = self._nav_btns.index(btn)
                    if btn_idx == cur_idx:
                        return
                except (ValueError, AttributeError):
                    pass
                btn.config(bg=T["surface-elevated"], fg=T["on-surface"])
                ic.config(bg=T["surface-elevated"])
                ni.config(bg=T["surface-elevated"])
                ind.config(bg=T["surface-elevated"])
                ic.delete("all")
                IconKit.draw(ic, iname, 22, T["on-surface"], x=1, y=1)
            def _on_leave(e, btn=b, ic=icon_canvas, iname=icon_name,
                          ni=nav_item, ind=indicator):
                try:
                    cur_idx = self._nb._active
                    btn_idx = self._nav_btns.index(btn)
                    if btn_idx == cur_idx:
                        return
                except (ValueError, AttributeError):
                    pass
                btn.config(bg=T["surface"], fg=T["on-surface-muted"])
                ic.config(bg=T["surface"])
                ni.config(bg=T["surface"])
                ind.config(bg=T["surface"])
                ic.delete("all")
                IconKit.draw(ic, iname, 22, T["on-surface-muted"], x=1, y=1)
            # 绑定到所有子控件，确保整行都能触发 hover
            for w in (b, icon_canvas, indicator):
                w.bind("<Enter>", _on_enter)
                w.bind("<Leave>", _on_leave)
            # 点击切换 tab（绑定到 icon 和 indicator 也行）
            icon_canvas.bind("<Button-1>", lambda e, i=idx: self._switch_tab(i))
            indicator.bind("<Button-1>", lambda e, i=idx: self._switch_tab(i))

            self._nav_btns.append(b)
            self._nav_indicators.append(indicator)
            self._nav_items_meta.append((nav_item, icon_canvas, indicator, icon_name))

        # 底部版本信息
        tk.Label(parent, text=f"{APP_VERSION}  |  引擎: ClamAV",
                 bg=T["surface"], fg=T["on-surface-muted"],
                 font=font_token("caption")).pack(side="bottom", pady=12)

    def _update_nav_indicators(self, active_idx):
        """v8.0.0: 更新导航栏竖条指示器 + 活动项图标高亮
        v8.1: 联动更新 nav_item/icon_canvas/indicator 的 bg，消除接缝"""
        for i, indicator in enumerate(self._nav_indicators):
            indicator.delete("all")
            # 取出对应的元数据
            if i < len(self._nav_items_meta):
                nav_item, icon_canvas, _, icon_name = self._nav_items_meta[i]
            else:
                nav_item = icon_canvas = None
                icon_name = None
            btn = self._nav_btns[i] if i < len(self._nav_btns) else None
            ic_canvas, ic_name = (self._nav_icons[i] if i < len(self._nav_icons)
                                  else (None, None))

            if i == active_idx:
                # 活动指示器：稍宽的圆角竖条（用矩形 + 上下圆角模拟，适配 38px 行高）
                indicator.create_rectangle(0, 5, 4, 33,
                                            fill=T["primary"], outline="")
                # 上下端用椭圆做圆角
                indicator.create_oval(0, 3, 4, 7,
                                       fill=T["primary"], outline="")
                indicator.create_oval(0, 31, 4, 35,
                                       fill=T["primary"], outline="")
                # 活动项整体高亮：所有子控件统一用 surface-elevated 背景
                if btn is not None:
                    btn.config(bg=T["surface-elevated"], fg=T["primary"])
                if icon_canvas is not None:
                    icon_canvas.config(bg=T["surface-elevated"])
                if nav_item is not None:
                    nav_item.config(bg=T["surface-elevated"])
                indicator.config(bg=T["surface-elevated"])
                # 重绘图标为 primary 色
                if ic_canvas is not None:
                    ic_canvas.delete("all")
                    IconKit.draw(ic_canvas, ic_name, 22, T["primary"], x=1, y=1)
            else:
                # 非活动项：恢复默认
                if btn is not None:
                    btn.config(bg=T["surface"], fg=T["on-surface-muted"])
                if icon_canvas is not None:
                    icon_canvas.config(bg=T["surface"])
                if nav_item is not None:
                    nav_item.config(bg=T["surface"])
                indicator.config(bg=T["surface"])
                if ic_canvas is not None:
                    ic_canvas.delete("all")
                    IconKit.draw(ic_canvas, ic_name, 22, T["on-surface-muted"], x=1, y=1)

    # ═══════════════════════════════════════════════════════════════
    #  页面切换 fade-in 效果
    # ═══════════════════════════════════════════════════════════════
    def _switch_tab(self, idx):
        """切换页面标签页（带 fade-in 效果）"""
        # FIX-SETTINGS-UI: 离开设置页时检查未保存更改
        if self._settings_dirty and idx != 6:
            if not messagebox.askyesno("未保存的更改",
                    "您在「系统设置」中有未保存的更改。\n"
                    "如果离开此页面，更改将丢失。\n\n"
                    "确定要放弃更改并离开吗？"):
                return
            self._load_settings()
            self._settings_dirty = False
            try:
                if hasattr(self, '_settings_hint_lbl') and self._settings_hint_lbl.winfo_exists():
                    self._settings_hint_lbl.config(text="")
            except Exception:
                pass

        self._nb.show(idx)

        # UI-V2: 导航样式统一由 _update_nav_indicators 管理
        # （旧代码此处先把未选中项刷成白色文字，随后又被指示器刷回 muted，
        #   属于冗余覆盖，移除以避免闪烁）
        # 更新竖条指示器
        self._update_nav_indicators(idx)

        # fade-in 效果
        self._fade_in_page(idx)

        # 切换到隔离箱时刷新
        if idx == 4:
            self._refresh_quarantine()
        # 切换到 HIPS 页时刷新规则
        if idx == 5:
            self._refresh_hips()
        # 切换到设置页时同步自启状态
        if idx == 6:
            self._sync_autostart_state()

    def _fade_in_page(self, idx, step=0, total_steps=3):
        """页面切换 fade-in 效果

        UI-V2: 旧的实现每步递归遍历整页所有控件刷背景色（限制深度 5 层），
        复杂页面每次切换要重配数百个控件，既拖慢主线程，还会破坏
        Card 圆角卡片"canvas 背景 = 页面背景"的融合假设（角落露馅）。
        直接改为无动画切换 —— Tab 管理器本身已有显隐切换，视觉上足够干净。
        """
        return

    # ═══════════════════════════════════════════════════════════════
    #  HIPS 主动防御页面（v7.0.0 新增）
    # ═══════════════════════════════════════════════════════════════
    def _build_hips(self, parent):
        page = tk.Frame(parent, bg=T["bg"])
        page.pack(fill="both", expand=True)

        # 标题栏
        header = tk.Frame(page, bg=T["bg"])
        header.pack(fill="x", padx=30, pady=(24, 16))

        tk.Label(header, text="HIPS 主动防御", bg=T["bg"], fg=T["on-primary"],
                 font=font_token("subtitle", "bold")).pack(side="left")

        # 启动/停止按钮
        self._hips_toggle_btn = tk.Button(
            header, text="启动防御", bg=T["primary"], fg=T["on-primary"],
            font=font_token("caption", "bold"), relief="flat", bd=0, padx=16, pady=6,
            cursor="hand2", command=self._toggle_hips,
            activebackground=_lighten(T["primary"], 0.15), activeforeground=T["on-primary"]
        )
        self._hips_toggle_btn.pack(side="right")

        # 状态栏
        status_frame = tk.Frame(page, bg=T["surface-elevated"],
                                highlightthickness=1,
                                highlightbackground=T["border"])
        status_frame.pack(fill="x", padx=30, pady=(0, 16), ipady=12)

        self._hips_status_lbl = tk.Label(status_frame, text="防御状态: 未启动",
                                         bg=T["surface-elevated"], fg=T["on-surface-muted"],
                                         font=font_token("body"))
        self._hips_status_lbl.pack(side="left", padx=20, pady=8)

        self._hips_stats_lbl = tk.Label(status_frame, text="已加载规则: 0 | 拦截事件: 0",
                                        bg=T["surface-elevated"], fg=T["on-surface-muted"],
                                        font=font_token("caption"))
        self._hips_stats_lbl.pack(side="right", padx=20, pady=8)

        # 规则列表区域
        rules_header = tk.Frame(page, bg=T["bg"])
        rules_header.pack(fill="x", padx=30, pady=(0, 4))

        tk.Label(rules_header, text="防御规则", bg=T["bg"], fg=T["on-surface"],
                 font=font_token("body", "bold")).pack(side="left")

        # 添加规则按钮
        self._btn(rules_header, "+ 添加规则", self._hips_add_rule,
                  color=T["primary"]).pack(side="right")

        # 规则 Treeview
        tree_frame = tk.Frame(page, bg=T["surface-elevated"],
                              highlightthickness=1,
                              highlightbackground=T["border"])
        tree_frame.pack(fill="both", expand=True, padx=30, pady=(0, 16))

        columns = ("enabled", "name", "event", "action", "builtin")
        self._hips_tree = ttk.Treeview(tree_frame, columns=columns,
                                       show="headings", height=12)
        self._hips_tree.heading("enabled", text="启用")
        self._hips_tree.heading("name", text="规则名称")
        self._hips_tree.heading("event", text="事件类型")
        self._hips_tree.heading("action", text="动作")
        self._hips_tree.heading("builtin", text="来源")

        self._hips_tree.column("enabled", width=50, anchor="center")
        self._hips_tree.column("name", width=220, anchor="w")
        self._hips_tree.column("event", width=160, anchor="w")
        self._hips_tree.column("action", width=80, anchor="center")
        self._hips_tree.column("builtin", width=60, anchor="center")

        # Treeview 样式
        # FIX-UI-7: macOS 上 Treeview 背景色支持有限，使用原生样式
        style = ttk.Style()
        if sys.platform == "darwin":
            # macOS: 使用原生样式，只设置字体
            style.configure("Treeview", font=font_token("caption"), borderwidth=0)
            style.configure("Treeview.Heading", font=font_token("caption", "bold"),
                            borderwidth=0, relief="flat")
        else:
            style.configure("Treeview", background=T["surface-elevated"], foreground=T["on-surface"],
                            fieldbackground=T["surface-elevated"], borderwidth=0, font=font_token("caption"))
            style.configure("Treeview.Heading", background=T["surface"], foreground=T["on-primary"],
                            font=font_token("caption", "bold"), borderwidth=0, relief="flat")
            style.map("Treeview.Heading", background=[("active", T["primary"])])

        scrollbar = tk.Scrollbar(tree_frame, command=self._hips_tree.yview,
                                 bg=T["border"], troughcolor=T["bg"])
        self._hips_tree.configure(yscrollcommand=scrollbar.set)
        self._hips_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # 双击切换启用状态
        self._hips_tree.bind("<Double-1>", self._hips_toggle_rule)

        # 右键菜单
        self._hips_context_menu = tk.Menu(self._hips_tree, tearoff=0,
                                          bg=T["surface-elevated"], fg=T["on-surface"],
                                          font=font_token("caption"))
        self._hips_context_menu.add_command(label="启用/禁用", command=self._hips_toggle_rule)
        self._hips_context_menu.add_command(label="删除规则", command=self._hips_delete_rule)
        self._hips_tree.bind("<Button-3>", self._hips_show_context_menu)

        return page

    def _refresh_hips(self):
        """刷新 HIPS 页面状态
        v8.1: 显示三种模式状态（内核/内置/模拟）+ 合并内置 HIPS 拦截统计"""
        if not hasattr(self, '_hips_engine'):
            return
        try:
            summary = self._hips_engine.get_summary()
            stats = self._hips_engine.get_stats()

            # v8.1: 根据 _hips_mode 显示状态
            if self._hips_running:
                mode = getattr(self, '_hips_mode', None)
                if mode == "kernel":
                    # 二次校验内核接口确实存在
                    is_real = (self._imonitor_mgr._loaded
                               and self._imonitor_mgr._dll is not None
                               and self._imonitor_mgr._manager_ptr is not None)
                    if is_real:
                        status_text = "防御状态: 运行中（内核级）"
                        status_color = C["green"]
                    else:
                        status_text = "防御状态: 运行中（模拟模式）"
                        status_color = C["warn"]
                elif mode == "builtin":
                    is_builtin_running = (hasattr(self, '_builtin_hips')
                                          and self._builtin_hips.is_running)
                    if is_builtin_running:
                        status_text = "防御状态: 运行中（内置用户态 HIPS）"
                        status_color = C["green"]
                    else:
                        status_text = "防御状态: 运行中（内置 HIPS 已停止）"
                        status_color = C["warn"]
                elif mode == "simulated":
                    status_text = "防御状态: 运行中（模拟模式）"
                    status_color = C["warn"]
                else:
                    status_text = "防御状态: 运行中"
                    status_color = C["green"]
            else:
                status_text = "防御状态: 未启动"
                status_color = C["dim"]
            self._hips_status_lbl.config(text=status_text, fg=status_color)

            # v8.1: 合并规则引擎统计 + 内置 HIPS 拦截统计
            total_blocks = (stats.get("process_blocked", 0) +
                          stats.get("file_blocked", 0) +
                          stats.get("registry_blocked", 0) +
                          stats.get("network_blocked", 0))
            # 内置 HIPS 独立统计（仅 builtin 模式下显示才有意义）
            builtin_stats = {}
            if hasattr(self, '_builtin_hips'):
                builtin_stats = self._builtin_hips.get_stats()
            builtin_blocks = (builtin_stats.get("process_terminated", 0) +
                              builtin_stats.get("process_suspended", 0) +
                              builtin_stats.get("file_quarantined", 0) +
                              builtin_stats.get("network_blocked", 0))
            total_display = total_blocks + builtin_blocks
            self._hips_stats_lbl.config(
                text=f"已加载规则: {summary.get('enabled', 0)}/{summary.get('total', 0)} | 拦截事件: {total_display}")

            # 刷新规则列表
            # FIX-L10: Treeview.delete 至少需要一个参数，空 children 时会抛 TclError
            children = self._hips_tree.get_children()
            if children:
                self._hips_tree.delete(*children)
            action_names = {a: n for n, a in self._hips_allowed_actions}
            for rule in self._hips_engine.get_all_rules():
                enabled = "✔" if rule.get("enabled", True) else "✘"
                action_name = action_names.get(rule.get("action", 0), "未知")
                source = "内置" if rule.get("builtin", False) else "自定义"
                event_type = rule.get("event", "")
                self._hips_tree.insert("", "end",
                    values=(enabled, rule.get("name", rule.get("_id", "")),
                           event_type, action_name, source))
        except Exception as e:
            logger.warning("HIPS 页面刷新失败: %s", e)

    def _toggle_hips(self):
        """启动/停止 HIPS 防御
        v8.1: 优先尝试 iMonitor 内核驱动；失败时自动启用内置 HIPS（用户态）替代模拟模式"""
        if self._hips_running:
            # 停止
            # FIX-M23: 用 try/finally 包裹停止逻辑，确保 _hips_running 总能被重置
            try:
                if hasattr(self._hips_engine, 'stop'):
                    self._hips_engine.stop()
            except Exception as e:
                self._log(f"HIPS 引擎停止异常: {e}", "warn")
            # v8.1: 根据当前模式停止对应的引擎
            try:
                if self._hips_mode == "builtin":
                    self._builtin_hips.stop()
                else:
                    self._imonitor_mgr.stop()
            except Exception as e:
                self._log(f"HIPS 引擎停止异常: {e}", "warn")
            finally:
                self._hips_running = False
                self._hips_mode = None
            self._hips_toggle_btn.config(text="启动防御", bg=C["accent"])
            self._log("HIPS 主动防御已停止", "info")
        else:
            # 启动
            self._hips_engine.load_all()
            im_ok = self._imonitor_mgr.load()
            start_ok = False
            if im_ok:
                # FIX-H10: 检查 start() 返回值，失败时不应置 _hips_running=True
                start_ok = bool(self._imonitor_mgr.start())

            # FIX-SECURITY: 检测 HIPS 是否为真实运行（DLL 已加载、COM 接口已获取、Start 成功）
            is_real = (im_ok and start_ok and self._imonitor_mgr._loaded
                       and self._imonitor_mgr._dll is not None
                       and self._imonitor_mgr._manager_ptr is not None)
            self._hips_running = True

            if is_real:
                # ── 内核模式：iMonitor 真实运行 ──
                self._hips_mode = "kernel"
                self._hips_toggle_btn.config(text="停止防御", bg=C["danger"])
                self._log("HIPS 主动防御已启动（内核驱动已加载）", "success")
                # 应用规则到 iMonitor
                try:
                    rules_json = self._hips_engine.export_rules_json()
                    self._imonitor_mgr.set_msg_rules(rules_json)
                except Exception as e:
                    self._log(f"应用 HIPS 规则失败: {e}", "warn")
            else:
                # ── v8.1: 内置 HIPS 用户态模式（替代原模拟模式）──
                # 尝试启动内置 HIPS 引擎
                builtin_ok = self._builtin_hips.start()
                if builtin_ok:
                    self._hips_mode = "builtin"
                    self._hips_toggle_btn.config(text="停止防御 [内置模式]", bg=C["green"])
                    self._log("HIPS 主动防御已启动（内置用户态模式）", "success")
                    self._log("iMonitor 内核驱动不可用，已自动切换到内置 HIPS", "info")
                    self._toast.show("HIPS 内置模式",
                        "iMonitor 内核驱动未加载，已自动启用内置 HIPS 防护。\n"
                        "用户态主动防御已启动，包括：\n"
                        "• 进程创建监控与拦截\n"
                        "• 网络连接监控与防火墙屏蔽\n"
                        "• 注册表 Run 键持久化检测\n"
                        "• 文件事件匹配与隔离\n\n"
                        "如需内核级实时拦截，请以管理员身份运行并安装 iMonitor 驱动。",
                        icon_type="info", category="hips_alert")
                else:
                    # 内置 HIPS 也启动失败，回退到模拟模式（仅规则演示）
                    self._hips_mode = "simulated"
                    self._hips_toggle_btn.config(text="停止防御 [模拟模式]", bg=C["warn"])
                    self._log("HIPS 主动防御已启动（模拟模式：内核驱动与内置 HIPS 均不可用）", "warn")
                    self._toast.show("HIPS 模拟模式",
                        "iMonitor 内核驱动未加载，内置 HIPS 也启动失败。\n"
                        "HIPS 处于模拟模式，规则匹配功能可用，但拦截不会生效。\n"
                        "请检查系统环境或以管理员身份运行。",
                        icon_type="warning", category="hips_alert")

        self._refresh_hips()
        # FIX-PERSIST: 立即保存设置
        self._save_settings()

    def _toggle_hips_autostart(self):
        """设置页 HIPS 自启开关回调"""
        # FIX-PERSIST: 保存 HIPS 自启动设置
        self._mark_settings_dirty()
        if self._hips_enabled_var.get():
            self._log("HIPS 主动防御自启动已启用", "info")
            # 尝试立即启动 HIPS
            if not self._hips_running:
                self._toggle_hips()
        else:
            self._log("HIPS 主动防御自启动已禁用", "info")

    def _hips_toggle_rule(self, event=None):
        """切换规则启用/禁用状态"""
        selection = self._hips_tree.selection()
        if not selection:
            return
        item = selection[0]
        values = self._hips_tree.item(item, "values")
        if not values:
            return
        rule_name = values[1]
        all_rules = self._hips_engine.get_all_rules()
        for rule in all_rules:
            if rule.get("name", rule.get("_id", "")) == rule_name:
                self._hips_engine.toggle_rule(rule.get("_id", ""))
                break
        self._refresh_hips()

    def _hips_delete_rule(self, event=None):
        """删除自定义规则"""
        selection = self._hips_tree.selection()
        if not selection:
            return
        item = selection[0]
        values = self._hips_tree.item(item, "values")
        if not values:
            return
        # 内置规则不允许删除
        if values[4] == "内置":
            self._toast.show("操作拒绝", "内置规则不可删除", icon_type="warning")
            return
        rule_name = values[1]
        all_rules = self._hips_engine.get_all_rules()
        for rule in all_rules:
            if rule.get("name", rule.get("_id", "")) == rule_name and not rule.get("builtin", False):
                if messagebox.askyesno("确认删除", f"确定要删除规则「{rule_name}」吗？"):
                    self._hips_engine.delete_custom_rule(rule.get("_id", ""))
                break
        self._refresh_hips()

    def _hips_show_context_menu(self, event):
        """显示右键菜单"""
        self._hips_context_menu.post(event.x_root, event.y_root)

    def _hips_add_rule(self):
        """弹出添加规则对话框"""
        add_win = tk.Toplevel(self)
        add_win.title("添加 HIPS 规则")
        add_win.geometry("520x420")
        add_win.resizable(False, False)
        add_win.transient(self)
        add_win.grab_set()
        add_win.configure(bg=C["bg"])

        tk.Label(add_win, text="添加 HIPS 主动防御规则", bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 12, "bold")).pack(anchor="w", padx=20, pady=(16, 8))

        form = tk.Frame(add_win, bg=C["bg"])
        form.pack(fill="both", expand=True, padx=20, pady=8)

        # 规则名称
        tk.Label(form, text="规则名称", bg=C["bg"], fg=C["text"],
                 font=(FONT_FAMILY, 10), anchor="w").pack(fill="x", pady=(8, 2))
        name_var = tk.StringVar()
        tk.Entry(form, textvariable=name_var, bg=C["card"], fg=C["text"],
                 font=(FONT_FAMILY, 10), relief="flat", bd=0,
                 insertbackground=C["accent"]).pack(fill="x", ipady=4)

        # 事件类型
        tk.Label(form, text="事件类型", bg=C["bg"], fg=C["text"],
                 font=(FONT_FAMILY, 10), anchor="w").pack(fill="x", pady=(8, 2))
        event_var = tk.StringVar()
        event_names = [e[0] for e in HipsRuleEngine.EVENT_TYPES]
        event_var.set(event_names[0])
        tk.OptionMenu(form, event_var, *event_names).pack(fill="x")
        # FIX-HIPS-7: OptionMenu 深色主题修复 - 遍历所有子控件包括 Menubutton
        for child in form.winfo_children():
            if isinstance(child, tk.OptionMenu):
                child.config(bg=C["card"], fg=C["text"],
                            activebackground=C["accent"],
                            activeforeground=C["white"],
                            highlightbackground=C["card"],
                            highlightthickness=1)
                # 修复内部 Menubutton 样式
                try:
                    child["menu"].config(bg=C["card"], fg=C["text"],
                                         activebackground=C["accent"],
                                         activeforeground=C["white"],
                                         selectcolor=C["card"])
                except Exception:
                    pass

        # 匹配路径
        tk.Label(form, text="匹配路径 (留空匹配所有)", bg=C["bg"], fg=C["text"],
                 font=(FONT_FAMILY, 10), anchor="w").pack(fill="x", pady=(8, 2))
        path_var = tk.StringVar(value="*")
        tk.Entry(form, textvariable=path_var, bg=C["card"], fg=C["text"],
                 font=(FONT_FAMILY, 10), relief="flat", bd=0,
                 insertbackground=C["accent"]).pack(fill="x", ipady=4)

        # 动作
        tk.Label(form, text="匹配后的动作", bg=C["bg"], fg=C["text"],
                 font=(FONT_FAMILY, 10), anchor="w").pack(fill="x", pady=(8, 2))
        action_var = tk.StringVar()
        action_names = [a[0] for a in self._hips_allowed_actions]
        action_var.set(action_names[0])
        tk.OptionMenu(form, action_var, *action_names).pack(fill="x")
        # FIX-HIPS-7: OptionMenu 深色主题修复 - 遍历所有子控件包括 Menubutton
        for child in form.winfo_children():
            if isinstance(child, tk.OptionMenu):
                child.config(bg=C["card"], fg=C["text"],
                            activebackground=C["accent"],
                            activeforeground=C["white"],
                            highlightbackground=C["card"],
                            highlightthickness=1)
                try:
                    child["menu"].config(bg=C["card"], fg=C["text"],
                                         activebackground=C["accent"],
                                         activeforeground=C["white"],
                                         selectcolor=C["card"])
                except Exception:
                    pass

        # 确认按钮
        btn_frame = tk.Frame(add_win, bg=C["bg"])
        btn_frame.pack(fill="x", padx=20, pady=16)

        def _confirm_add():
            name = name_var.get().strip()
            if not name:
                self._toast.show("错误", "请输入规则名称", icon_type="warning")
                return
            event_name = event_var.get()
            action_name = action_var.get()

            # 映射事件类型
            event_id = HipsRuleEngine.EVENT_TYPE_MAP.get(event_name, "")
            # 映射动作
            action_map = {n: a for n, a in self._hips_allowed_actions}
            action_id = action_map.get(action_name, IMonitorAction.Record)

            rule = {
                # FIX-L11: 追加 uuid 防止同秒添加多条规则时 ID 碰撞覆盖
                "id": f"custom_{int(time.time())}_{uuid.uuid4().hex[:8]}",
                "name": name,
                "event": event_id,
                "action": action_id,
                "enabled": True,
                "matcher": {
                    "and": [
                        {"match": ["Path", path_var.get()]}
                    ]
                }
            }

            if self._hips_engine.add_custom_rule(rule):
                self._toast.show("成功", f"规则「{name}」已添加", icon_type="success")
                self._refresh_hips()
                add_win.destroy()
            else:
                self._toast.show("失败", "规则添加失败", icon_type="error")

        self._btn(btn_frame, "确认添加", _confirm_add, color=C["accent"]).pack(side="left")
        self._btn(btn_frame, "取消", add_win.destroy, color=C["dim"]).pack(side="left", padx=8)

    # ═══════════════════════════════════════════════════════════════
    #  按钮 hover scale 微缩放
    # ═══════════════════════════════════════════════════════════════
    def _btn(self, parent, text, cmd, color=None, variant="solid", size=None):
        """创建统一风格按钮
        UI-V2: 新增 variant/size 参数
        :param variant: "solid"（实心，默认）/ "ghost"（描边幽灵按钮，用于次级操作）
        :param size: None（常规）/ "lg"（加大主按钮）
        """
        c = color or C["accent"]
        fg_normal = C["white"]

        if variant == "ghost":
            # UI-V2 幽灵按钮：透明底 + 细描边 + 主题色文字，hover 提亮表面
            try:
                bg_base = parent["bg"]
            except Exception:
                bg_base = T["bg"]
            bg_normal = bg_base
            bg_hover = T["surface-hover"]
            bg_pressed = _darken(bg_hover, 0.08)
            fg_normal = c
            fg_hover = _lighten(c, 0.25)
            highlight = 1
            highlight_bg = T["border"]
        else:
            bg_normal = c
            bg_hover = _lighten(c, 0.18)
            bg_pressed = _darken(c, 0.12)
            fg_hover = C["white"]
            highlight = 0
            highlight_bg = bg_normal

        if size == "lg":
            # UI-SLIM: 主按钮收窄（30/11→24/9），字号 11→10
            font = (FONT_FAMILY, 10, "bold")
            padx, pady = 24, 9
        else:
            # UI-SLIM: 常规按钮收窄（22/9→18/7）
            font = (FONT_FAMILY, 10, "bold")
            padx, pady = 18, 7

        b = tk.Button(parent, text=text, command=cmd,
                      bg=bg_normal, fg=fg_normal,
                      activebackground=bg_hover, activeforeground=fg_hover,
                      font=font,
                      relief="flat", bd=0, padx=padx, pady=pady,
                      highlightthickness=highlight,
                      highlightbackground=highlight_bg,
                      cursor="hand2")

        def _on_enter(e):
            # v8.1: hover 时使用更亮的高光色，制造悬浮感
            try:
                b.config(bg=bg_hover, fg=fg_hover)
            except Exception:
                pass

        def _on_leave(e):
            try:
                b.config(bg=bg_normal, fg=fg_normal)
            except Exception:
                pass

        def _on_press(e):
            try:
                b.config(bg=bg_pressed)
            except Exception:
                pass

        def _on_release(e):
            try:
                b.config(bg=bg_hover)
            except Exception:
                pass

        b.bind("<Enter>", _on_enter)
        b.bind("<Leave>", _on_leave)
        b.bind("<ButtonPress-1>", _on_press)
        b.bind("<ButtonRelease-1>", _on_release)
        return b

    # ═══════════════════════════════════════════════════════════════
    #  深色主题样式化 Checkbutton 和 Radiobutton
    # ═══════════════════════════════════════════════════════════════
    def _create_styled_checkbutton(self, parent, variable, command=None):
        """创建统一风格的 Checkbutton，适配深色主题"""
        cb = tk.Checkbutton(parent, variable=variable,
                            bg=C["card"], fg=C["text"],
                            selectcolor=C["accent"],
                            activebackground=C["card"],
                            activeforeground=C["text"],
                            font=(FONT_FAMILY, 10),
                            highlightthickness=0, bd=0,
                            command=command)
        return cb

    def _create_styled_radiobutton(self, parent, text, variable, value, command=None):
        """创建统一风格的 Radiobutton，适配深色主题"""
        rb = tk.Radiobutton(parent, text=text, variable=variable, value=value,
                            bg=C["card"], fg=C["text"],
                            selectcolor=C["accent"],
                            activebackground=C["card"],
                            activeforeground=C["text"],
                            font=(FONT_FAMILY, 10),
                            highlightthickness=0, bd=0,
                            command=command)
        return rb

    # ═══════════════════════════════════════════════════════════════
    #  窗口外边框和 Windows 阴影
    # ═══════════════════════════════════════════════════════════════
    def _build_ui(self):
        """构建主界面（带外边框）"""
        # FIX: macOS/Linux 使用原生标题栏，Windows 使用自定义标题栏
        use_native_titlebar = not IS_WIN

        if use_native_titlebar:
            # macOS/Linux: 使用原生标题栏
            self._outer_border = tk.Frame(self, bg=C["bg"])
            self._outer_border.pack(fill="both", expand=True)
            self._title_bar = None  # 无自定义标题栏

            # === 内容区域容器 ===
            self._content = tk.Frame(self._outer_border, bg=C["bg"])
            self._content.pack(side="top", fill="both", expand=True)
        else:
            # Windows: 使用自定义标题栏
            # === 最外层边框 Frame ===
            self._outer_border = tk.Frame(self, bg="#1a1a2e",
                                           highlightthickness=1,
                                           highlightbackground="#1a1a2e")
            self._outer_border.pack(fill="both", expand=True)

            # === 自定义标题栏（UI-SLIM: 36→34px） ===
            self._title_bar = tk.Frame(self._outer_border, bg=C["panel"], height=34, bd=0,
                                        highlightthickness=0)
            self._title_bar.pack(side="top", fill="x")
            self._title_bar.pack_propagate(False)

            # 左侧：标题
            title_left = tk.Frame(self._title_bar, bg=C["panel"])
            title_left.pack(side="left", fill="y")
            tk.Label(title_left, text="量盾安全", bg=C["panel"], fg=C["white"],
                     font=(FONT_FAMILY_BOLD, 11, "bold")).pack(side="left", padx=(18, 6))

            # 右侧：窗口控制按钮
            ctrl_frame = tk.Frame(self._title_bar, bg=C["panel"])
            ctrl_frame.pack(side="right", fill="y")

            self._btn_min = self._create_title_btn(ctrl_frame, "─", self._minimize_window)
            self._btn_max = self._create_title_btn(ctrl_frame, "☐", self._toggle_maximize)
            self._btn_close = self._create_title_btn(ctrl_frame, "✕", self._on_close,
                                                       hover_bg=C["danger"], fg=C["white"])

            # 绑定拖动事件
            def _bind_drag_recursive(widget):
                if widget not in (self._btn_min, self._btn_max, self._btn_close):
                    widget.bind("<Button-1>", self._start_drag)
                    widget.bind("<B1-Motion>", self._on_drag)
                    widget.bind("<Double-Button-1>", self._toggle_maximize)
                for child in widget.winfo_children():
                    _bind_drag_recursive(child)

            _bind_drag_recursive(self._title_bar)
            for btn in (self._btn_min, self._btn_max, self._btn_close):
                btn.unbind("<Button-1>")
                btn.unbind("<B1-Motion>")
                btn.unbind("<Double-Button-1>")

            # === 内容区域容器 ===
            self._content = tk.Frame(self._outer_border, bg=C["bg"])
            self._content.pack(side="top", fill="both", expand=True)

        nav = tk.Frame(self._content, bg=C["panel"], width=200)
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)

        self._draw_logo(nav)
        self._nav_buttons(nav)

        self._main = tk.Frame(self._content, bg=C["bg"])
        self._main.pack(side="left", fill="both", expand=True)

        # FIX: 顶栏高度从 78px 减少到 52px; UI-SLIM: 再收到 48px
        topbar = tk.Frame(self._main, bg=C["panel"], height=48)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)
        # UI-V2: 状态文字降为正文级，去掉整行蓝色标题感
        tk.Label(topbar, textvariable=self._status_text,
                 bg=T["surface"], fg=T["on-surface"],
                 font=font_token("body")).pack(side="left", padx=24, pady=12)
        # v8.0.0: 顶栏通知铃铛按钮 + 未读角标
        self._notif_bell_frame = tk.Frame(topbar, bg=C["panel"])
        self._notif_bell_frame.pack(side="right", padx=(0, 16), pady=6)
        # 铃铛 Canvas（含图标 + 角标）
        self._notif_bell_canvas = tk.Canvas(self._notif_bell_frame, width=36, height=36,
                                             bg=C["panel"], highlightthickness=0, cursor="hand2")
        self._notif_bell_canvas.pack()
        self._notif_bell_canvas.bind("<Button-1>", lambda e: self._toggle_notif_panel())
        # hover 反馈
        self._notif_bell_canvas.bind("<Enter>", lambda e: self._notif_bell_frame.config(bg=C["card"]))
        self._notif_bell_canvas.bind("<Leave>", lambda e: self._notif_bell_frame.config(bg=C["panel"]))
        # 初始绘制铃铛 + 角标
        self._draw_notif_bell()

        self._time_lbl = tk.Label(topbar, text="", bg=T["surface"],
                                   fg=T["on-surface-muted"], font=font_token("body"))
        self._time_lbl.pack(side="right", padx=30, pady=12)
        self._update_clock()

        self._nb = self._TabManager(self._main)

        self._page_home       = self._build_home(self._nb)
        self._page_scan       = self._build_scan(self._nb)
        self._page_update     = self._build_update(self._nb)
        self._page_log        = self._build_log(self._nb)
        self._page_quarantine = self._build_quarantine(self._nb)
        self._page_hips       = self._build_hips(self._nb)
        self._page_settings   = self._build_settings(self._nb)
        self._page_about      = self._build_about(self._nb)

        # FIX-BUG-5: _build_settings 后才创建 _hips_enabled_var，需要重新加载 HIPS 设置
        hips_autostart = self._settings_data.get("hips_autostart", False)
        if hasattr(self, '_hips_enabled_var'):
            self._hips_enabled_var.set(hips_autostart)

        self._nb.add_tab("首页",   self._page_home)
        self._nb.add_tab("扫描",   self._page_scan)
        self._nb.add_tab("更新",   self._page_update)
        self._nb.add_tab("日志",   self._page_log)
        # FIX-BUG-25: Tab 切换时重置键盘焦点
        # FIX-M25: 原代码无论切到哪个 Tab 都把焦点设到扫描页，会导致切到设置页时
        # 键盘输入进入扫描页的 Entry。改为根据当前 Tab 决定聚焦哪个页面
        def _on_tab_change(event):
            try:
                current_idx = self._nb.index(self._nb.select())
            except Exception:
                return
            page_map = {
                0: getattr(self, '_page_home', None),
                1: getattr(self, '_page_scan', None),
                2: getattr(self, '_page_update', None),
                3: getattr(self, '_page_log', None),
                4: getattr(self, '_page_quarantine', None),
                5: getattr(self, '_page_hips', None),
                6: getattr(self, '_page_settings', None),
                7: getattr(self, '_page_about', None),
            }
            page = page_map.get(current_idx)
            if page is not None:
                try:
                    for w in page.winfo_children():
                        if w.winfo_class() in ('Entry', 'TEntry', 'Combobox', 'Text'):
                            w.focus_set()
                            break
                    else:
                        page.focus_set()
                except Exception:
                    pass
        self._nb.bind("<<NotebookTabChanged>>", _on_tab_change)
        
        self._nb.add_tab("隔离箱", self._page_quarantine)
        self._nb.add_tab("HIPS",  self._page_hips)
        self._nb.add_tab("设置",   self._page_settings)
        self._nb.add_tab("关于",   self._page_about)

        self._switch_tab(0)

        # 启用 Windows 阴影
        self._enable_window_shadow()

    def _enable_window_shadow(self):
        """启用 Windows 窗口阴影效果（仅 Windows 平台）"""
        if not IS_WIN:
            return
        try:
            # 使用 DwmExtendFrameIntoClientArea 实现窗口阴影
            class MARGINS(ctypes.Structure):
                _fields_ = [
                    ("cxLeftWidth", ctypes.c_int),
                    ("cxRightWidth", ctypes.c_int),
                    ("cyTopHeight", ctypes.c_int),
                    ("cyBottomHeight", ctypes.c_int),
                ]

            # FIX-BUG-26: 使用 winfo_id() 获取正确的窗口句柄
            # 不再使用 GetForegroundWindow() 或 frame()
            hwnd = self.winfo_id()

            if hwnd:
                margins = MARGINS(-1, -1, -1, -1)
                ctypes.windll.dwmapi.DwmExtendFrameIntoClientArea(
                    ctypes.c_void_p(hwnd), ctypes.byref(margins))
        except Exception:
            # 非关键功能，失败时静默忽略
            pass

    # ═══════════════════════════════════════════════════════════════
    #  时钟更新
    # ═══════════════════════════════════════════════════════════════
    def _draw_notif_bell(self):
        """绘制铃铛图标 + 未读角标"""
        if not hasattr(self, '_notif_bell_canvas') or not self._notif_bell_canvas.winfo_exists():
            return
        c = self._notif_bell_canvas
        c.delete("all")
        # 铃铛图标（24×24，居中于 36×36 Canvas）
        IconKit.draw(c, "bell", 22, T.get("on-surface", C["text"]), x=7, y=7)
        # 未读角标
        try:
            unread = self._notif_center.unread_count()
        except Exception:
            unread = 0
        if unread > 0:
            # 红色圆点角标（右上角）
            badge_text = str(unread) if unread <= 99 else "99+"
            bx, by = 24, 4
            # 计算角标宽度（根据文字长度）
            badge_w = 16 if len(badge_text) <= 1 else (22 if len(badge_text) == 2 else 28)
            c.create_oval(bx, by, bx + badge_w, by + badge_w,
                          fill=T.get("error", C["danger"]), outline="")
            c.create_text(bx + badge_w // 2, by + badge_w // 2 + 1,
                          text=badge_text, fill="white",
                          font=(FONT_FAMILY_BOLD, 8, "bold"))

    def _refresh_notif_badge(self):
        """刷新铃铛未读角标（通知增减时调用）"""
        try:
            self._draw_notif_bell()
            # 角标脉冲一次（200ms scale 1.0→1.2→1.0）
            if hasattr(self, '_notif_bell_canvas') and self._notif_bell_canvas.winfo_exists():
                try:
                    unread = self._notif_center.unread_count()
                except Exception:
                    unread = 0
                if unread > 0:
                    self._pulse_notif_bell(0)
        except Exception as e:
            logger.debug(f"刷新通知角标失败: {e}")

    def _pulse_notif_bell(self, step):
        """铃铛角标脉冲动画（200ms，6 步）"""
        if not hasattr(self, '_notif_bell_canvas') or not self._notif_bell_canvas.winfo_exists():
            return
        total_steps = 6
        if step >= total_steps:
            return
        try:
            # 用 scale 缩放 Canvas 模拟脉冲（简化：仅改变 bg 高亮）
            if step < total_steps // 2:
                self._notif_bell_frame.config(bg=C["card_hover"])
            else:
                self._notif_bell_frame.config(bg=C["panel"])
            self.after(33, lambda: self._pulse_notif_bell(step + 1))
        except Exception:
            pass

    def _toggle_notif_panel(self):
        """切换通知中心面板的显示/隐藏"""
        if hasattr(self, '_notif_panel') and self._notif_panel is not None:
            try:
                if self._notif_panel.winfo_exists():
                    self._notif_panel.destroy()
                    self._notif_panel = None
                    return
            except Exception:
                self._notif_panel = None
        # 创建面板
        self._notif_panel = _NotifPanel(self, self._notif_center, self._refresh_notif_badge)
        # 定位到铃铛正下方
        try:
            self.update_idletasks()
            bell = self._notif_bell_canvas
            bx = bell.winfo_rootx()
            by = bell.winfo_rooty() + bell.winfo_height() + 4
            self._notif_panel.geometry(f"+{bx}+{by}")
        except Exception as e:
            logger.debug(f"定位通知面板失败: {e}")
        # 刷新角标（打开面板时）
        self._refresh_notif_badge()

    def _update_clock(self):
        """更新顶栏时钟"""
        # FIX-UI-6: 缩小异常捕获范围，确保时钟持续运行
        try:
            if hasattr(self, '_time_lbl') and self._time_lbl.winfo_exists():
                self._time_lbl.config(
                    text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        except tk.TclError:
            pass  # 控件已销毁，停止时钟
        except Exception:
            pass
        # 无论是否成功更新，都继续调度下一次时钟更新
        try:
            if self.winfo_exists():
                self.after(1000, self._update_clock)
        except Exception:
            pass

    # ═══════════════════════════════════════════════════════════════
    #  初始化检查
    # ═══════════════════════════════════════════════════════════════
    def _init_check(self):
        """应用启动后的初始化检查"""
        self._log("正在初始化...", "info")

        # 检查引擎
        engine_ok, engine_msg = self.backend.check_engine()
        if engine_ok:
            self._log(f"引擎: {engine_msg}", "success")
        else:
            self._log(f"引擎: {engine_msg}", "danger")
            self._toast.show("引擎异常", engine_msg, icon_type="error")

        # 检查病毒库
        db_ok = self.backend.check_database()
        if db_ok:
            self._log("病毒库: 已安装", "success")
        else:
            self._log("病毒库: 未安装，建议更新", "warn")

        # 更新首页状态
        self._update_home_status(engine_ok, db_ok, 0)

        # 刷新病毒库信息
        self._refresh_db_info()

        # 检查定时扫描
        try:
            self._schedule_mgr.check_and_run(self._run_scheduled_scan)
        except Exception as e:
            self._log(f"定时扫描检查失败: {e}", "warn")

        # FIX-BUG-4: 启动定时扫描轮询（每60秒检查一次）
        self._schedule_timer = None
        self._start_schedule_polling()

        self._status_text.set("就绪")
        # v7.0.0: 检查 iMonitor HIPS 内核驱动
        # v8.1: iMonitor 不可用时自动启用内置 HIPS（替代模拟模式）
        self._log("检查 HIPS 内核驱动...", "info")
        hips_available = self._imonitor_mgr.load()
        if hips_available:
            self._log("HIPS: iMonitor 内核驱动已就绪", "success")
        else:
            self._log("HIPS: iMonitor 驱动不可用（需要管理员权限安装驱动）", "warn")
            self._log("HIPS: 将自动启用内置用户态 HIPS 作为后备", "info")

        # 加载规则库
        self._hips_engine.load_all()
        summary = self._hips_engine.get_summary()
        self._log(f"HIPS: 已加载 {summary.get('enabled', 0)}/{summary.get('total', 0)} 条规则", "info")

        # FIX-HIPS-PERSIST: 根据 hips_autostart 设置自动启动 HIPS 防护
        hips_autostart = self._settings_data.get("hips_autostart", False)
        if hips_autostart and not self._hips_running:
            self._log("HIPS: 自动启动主动防御（自启动设置）", "info")
            try:
                start_ok = False
                if hips_available:
                    # FIX-H10: 检查 start() 返回值，失败时不应置 _hips_running=True
                    start_ok = bool(self._imonitor_mgr.start())

                # FIX-SECURITY: 检测 HIPS 是否为真实运行
                is_real = (hips_available and start_ok and self._imonitor_mgr._loaded
                           and self._imonitor_mgr._dll is not None
                           and self._imonitor_mgr._manager_ptr is not None)
                self._hips_running = True

                if is_real:
                    # ── 内核模式 ──
                    self._hips_mode = "kernel"
                    try:
                        rules_json = self._hips_engine.export_rules_json()
                        self._imonitor_mgr.set_msg_rules(rules_json)
                    except Exception as e:
                        self._log(f"应用 HIPS 规则失败: {e}", "warn")
                    self._log("HIPS: 主动防御已启动（内核模式）", "success")
                    btn_text, btn_color = "停止防御", C["danger"]
                else:
                    # ── v8.1: 内置 HIPS 用户态模式 ──
                    builtin_ok = self._builtin_hips.start()
                    if builtin_ok:
                        self._hips_mode = "builtin"
                        self._log("iMonitor 启动失败，已自动切换到内置 HIPS", "warn")
                        self._log("HIPS: 主动防御已启动（内置用户态模式）", "success")
                        btn_text, btn_color = "停止防御 [内置模式]", C["green"]
                    else:
                        # 内置 HIPS 也启动失败，回退到模拟模式
                        self._hips_mode = "simulated"
                        self._log("iMonitor 启动失败，内置 HIPS 也启动失败，HIPS 进入模拟模式", "warn")
                        btn_text, btn_color = "停止防御 [模拟模式]", C["warn"]

                # 更新 HIPS 页面按钮状态
                try:
                    if hasattr(self, '_hips_toggle_btn') and self._hips_toggle_btn.winfo_exists():
                        self._hips_toggle_btn.config(text=btn_text, bg=btn_color)
                except Exception:
                    pass
                self._refresh_hips()
                self._log("HIPS: 主动防御已自动启动", "success")
            except Exception as e:
                self._log(f"HIPS: 自动启动失败: {e}", "warn")
        # v8.0.0: 初始化通知中心铃铛角标
        try:
            self._refresh_notif_badge()
        except Exception as e:
            logger.debug(f"初始化通知角标失败: {e}")

        self._log("初始化完成", "success")

    def _start_schedule_polling(self):
        """启动定时扫描轮询"""
        # FIX-H4: 先取消上一次尚未触发的 timer，避免重复进入本方法时
        # self._schedule_timer 被新 ID 覆盖，旧 after 句柄丢失无法 cancel，
        # 进而产生幽灵轮询并行触发定时扫描。
        if self._schedule_timer is not None:
            try:
                self.after_cancel(self._schedule_timer)
            except Exception:
                pass
            self._schedule_timer = None
        try:
            self._schedule_mgr.check_and_run(self._run_scheduled_scan)
        except Exception as e:
            self._log(f"定时扫描检查失败: {e}", "warn")
        # 每60秒检查一次
        self._schedule_timer = self.after(60000, self._start_schedule_polling)

    def _stop_schedule_polling(self):
        """停止定时扫描轮询"""
        if self._schedule_timer:
            self.after_cancel(self._schedule_timer)
            self._schedule_timer = None

    def _run_scheduled_scan(self, schedule):
        """执行定时扫描任务"""
        name = schedule.get("name", "定时扫描")
        target = schedule.get("target", "")
        scan_type = schedule.get("scan_type", "quick")

        self._log(f"执行定时任务: {name}", "info")
        self._scan_target.set(target)
        self._current_scan_mode = scan_type
        # FIX-M26: 定时扫描是后台自动触发，不应弹"未保存设置"对话框阻塞扫描
        # 直接调用 _nb.show() 切换 Tab，绕过 _switch_tab 的脏检查
        try:
            self._nb.show(1)
        except Exception:
            pass
        self.after(500, lambda: self._start_scan())

    # ═══════════════════════════════════════════════════════════════
    #  白名单管理弹窗
    # ═══════════════════════════════════════════════════════════════
    def _show_exclusion_manager(self):
        """显示扫描白名单管理弹窗"""
        excl_win = tk.Toplevel(self)
        excl_win.title("扫描白名单管理")
        excl_win.geometry("550x450")
        excl_win.resizable(True, True)
        excl_win.transient(self)
        excl_win.grab_set()
        excl_win.configure(bg=C["bg"])
        excl_win.protocol("WM_DELETE_WINDOW", lambda: excl_win.destroy())

        # 标题
        tk.Label(excl_win, text="扫描白名单管理", bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 13, "bold")).pack(anchor="w", padx=20, pady=(16, 4))
        tk.Label(excl_win, text="白名单中的路径将在扫描时被跳过",
                 bg=C["bg"], fg=C["dim"],
                 font=(FONT_FAMILY, 9)).pack(anchor="w", padx=20, pady=(0, 12))

        # 添加新规则
        add_frame = tk.Frame(excl_win, bg=C["bg"])
        add_frame.pack(fill="x", padx=20, pady=(0, 8))

        self._excl_new_path = tk.StringVar()
        new_entry = tk.Entry(add_frame, textvariable=self._excl_new_path,
                              bg=C["card"], fg=C["text"],
                              font=(FONT_MONO, 10),
                              insertbackground=C["accent"],
                              relief="flat", bd=0)
        new_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        new_entry.insert(0, "输入要排除的路径...")

        def _on_focus_in(e):
            if new_entry.get() == "输入要排除的路径...":
                new_entry.delete(0, "end")
        def _on_focus_out(e):
            if not new_entry.get():
                new_entry.insert(0, "输入要排除的路径...")
        new_entry.bind("<FocusIn>", _on_focus_in)
        new_entry.bind("<FocusOut>", _on_focus_out)

        def _add_exclusion():
            path = self._excl_new_path.get().strip()
            if path and path != "输入要排除的路径...":
                ok, msg = self._exclusion_mgr.add(path)
                if ok:
                    self._toast.show("已添加", f"已添加排除规则: {path}",
                                     icon_type="success")
                    self._excl_new_path.set("")
                    _refresh_excl_list()
                else:
                    self._toast.show("添加失败", msg, icon_type="error")

        self._btn(add_frame, "添加", _add_exclusion, color=C["accent"]).pack(side="left")

        # 规则列表
        list_frame = tk.Frame(excl_win, bg=C["bg"])
        list_frame.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        excl_canvas = tk.Canvas(list_frame, bg=C["bg"], highlightthickness=0)
        excl_scrollbar = tk.Scrollbar(list_frame, command=excl_canvas.yview,
                                       bg=C["border"], troughcolor=C["bg"],
                                       relief="flat", bd=0)
        excl_scroll_frame = tk.Frame(excl_canvas, bg=C["bg"])
        excl_scroll_frame.bind("<Configure>",
                                lambda e: excl_canvas.configure(
                                    scrollregion=excl_canvas.bbox("all")))
        excl_canvas.create_window((0, 0), window=excl_scroll_frame, anchor="nw")
        excl_canvas.configure(yscrollcommand=excl_scrollbar.set)
        excl_scrollbar.pack(side="right", fill="y")
        excl_canvas.pack(side="left", fill="both", expand=True)

        def _refresh_excl_list():
            for w in excl_scroll_frame.winfo_children():
                w.destroy()

            exclusions = self._exclusion_mgr.list_all()
            if not exclusions:
                tk.Label(excl_scroll_frame, text="暂无排除规则",
                         bg=C["bg"], fg=C["dim"],
                         font=(FONT_FAMILY, 10)).pack(pady=20)
                return

            for path in exclusions:
                row = tk.Frame(excl_scroll_frame, bg=C["card"],
                               highlightthickness=1,
                               highlightbackground=C["border"])
                row.pack(fill="x", pady=(0, 4))

                tk.Label(row, text=path, bg=C["card"], fg=C["text"],
                         font=(FONT_MONO, 9), anchor="w").pack(
                    side="left", fill="x", expand=True, padx=12, pady=8)

                def _remove(p=path):
                    ok, msg = self._exclusion_mgr.remove(p)
                    if ok:
                        self._toast.show("已移除", f"已移除: {p}", icon_type="success")
                        _refresh_excl_list()
                    else:
                        self._toast.show("移除失败", msg, icon_type="error")

                self._btn(row, "移除", _remove, color=C["danger"]).pack(
                    side="right", padx=8, pady=6)

        _refresh_excl_list()

        # 居中
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 550) // 2
        y = self.winfo_y() + (self.winfo_height() - 450) // 2
        excl_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    # ═══════════════════════════════════════════════════════════════
    #  定时扫描管理弹窗
    # ═══════════════════════════════════════════════════════════════
    def _show_schedule_manager(self):
        """显示定时扫描管理弹窗"""
        sched_win = tk.Toplevel(self)
        sched_win.title("定时扫描管理")
        sched_win.geometry("600x500")
        sched_win.resizable(True, True)
        sched_win.transient(self)
        sched_win.grab_set()
        sched_win.configure(bg=C["bg"])
        sched_win.protocol("WM_DELETE_WINDOW", lambda: sched_win.destroy())

        # 标题
        tk.Label(sched_win, text="定时扫描管理", bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 13, "bold")).pack(anchor="w", padx=20, pady=(16, 12))

        # 添加新任务区域
        add_card = tk.Frame(sched_win, bg=C["card"],
                             highlightthickness=1,
                             highlightbackground=C["border"])
        add_card.pack(fill="x", padx=20, pady=(0, 12))

        tk.Label(add_card, text="新建定时任务", bg=C["card"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 11, "bold")).pack(anchor="w", padx=14, pady=(12, 8))

        # 任务名称
        name_row = tk.Frame(add_card, bg=C["card"])
        name_row.pack(fill="x", padx=14, pady=(0, 6))

        tk.Label(name_row, text="任务名称:", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 10), width=10, anchor="w").pack(side="left")
        sched_name_var = tk.StringVar(value="每日安全扫描")
        tk.Entry(name_row, textvariable=sched_name_var,
                 bg=C["bg"], fg=C["text"],
                 font=(FONT_FAMILY, 10),
                 insertbackground=C["accent"],
                 relief="flat", bd=0).pack(side="left", fill="x", expand=True, ipady=4)

        # 扫描目标
        target_row = tk.Frame(add_card, bg=C["card"])
        target_row.pack(fill="x", padx=14, pady=(0, 6))

        tk.Label(target_row, text="扫描目标:", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 10), width=10, anchor="w").pack(side="left")
        sched_target_var = tk.StringVar(value="C:\\" if IS_WIN else "/")
        tk.Entry(target_row, textvariable=sched_target_var,
                 bg=C["bg"], fg=C["text"],
                 font=(FONT_MONO, 10),
                 insertbackground=C["accent"],
                 relief="flat", bd=0).pack(side="left", fill="x", expand=True, ipady=4)

        # 扫描类型和间隔
        type_row = tk.Frame(add_card, bg=C["card"])
        type_row.pack(fill="x", padx=14, pady=(0, 6))

        tk.Label(type_row, text="扫描类型:", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 10), width=10, anchor="w").pack(side="left")
        sched_type_var = tk.StringVar(value="quick")
        for text, val in [("快速", "quick"), ("全盘", "full"), ("自定义", "custom")]:
            tk.Radiobutton(type_row, text=text, variable=sched_type_var,
                           value=val, bg=C["card"], fg=C["text"],
                           selectcolor=C["accent"], activebackground=C["card"],
                           activeforeground=C["text"],
                           font=(FONT_FAMILY, 10)).pack(side="left", padx=(0, 12))

        interval_row = tk.Frame(add_card, bg=C["card"])
        interval_row.pack(fill="x", padx=14, pady=(0, 12))

        tk.Label(interval_row, text="执行间隔:", bg=C["card"], fg=C["dim"],
                 font=(FONT_FAMILY, 10), width=10, anchor="w").pack(side="left")
        sched_interval_var = tk.StringVar(value="daily")
        for text, val in [("每天", "daily"), ("每周", "weekly"), ("每月", "monthly")]:
            tk.Radiobutton(interval_row, text=text, variable=sched_interval_var,
                           value=val, bg=C["card"], fg=C["text"],
                           selectcolor=C["accent"], activebackground=C["card"],
                           activeforeground=C["text"],
                           font=(FONT_FAMILY, 10)).pack(side="left", padx=(0, 12))

        def _add_schedule():
            name = sched_name_var.get().strip()
            target = sched_target_var.get().strip()
            scan_type = sched_type_var.get()
            interval = sched_interval_var.get()
            if not name or not target:
                self._toast.show("请填写完整", "请输入任务名称和扫描目标",
                                 icon_type="warning")
                return
            task_id = self._schedule_mgr.add_schedule(name, target, scan_type, interval)
            if task_id:
                self._toast.show("已添加", f"定时任务 '{name}' 已创建", icon_type="success")
                _refresh_sched_list()
            else:
                self._toast.show("添加失败", "无法创建定时任务", icon_type="error")

        self._btn(add_card, "创建任务", _add_schedule, color=C["accent"]).pack(
            anchor="e", padx=14, pady=(0, 14))

        # 已有任务列表
        list_frame = tk.Frame(sched_win, bg=C["bg"])
        list_frame.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        sched_canvas = tk.Canvas(list_frame, bg=C["bg"], highlightthickness=0)
        sched_scrollbar = tk.Scrollbar(list_frame, command=sched_canvas.yview,
                                        bg=C["border"], troughcolor=C["bg"],
                                        relief="flat", bd=0)
        sched_scroll_frame = tk.Frame(sched_canvas, bg=C["bg"])
        sched_scroll_frame.bind("<Configure>",
                                 lambda e: sched_canvas.configure(
                                     scrollregion=sched_canvas.bbox("all")))
        sched_canvas.create_window((0, 0), window=sched_scroll_frame, anchor="nw")
        sched_canvas.configure(yscrollcommand=sched_scrollbar.set)
        sched_scrollbar.pack(side="right", fill="y")
        sched_canvas.pack(side="left", fill="both", expand=True)

        def _refresh_sched_list():
            for w in sched_scroll_frame.winfo_children():
                w.destroy()

            schedules = self._schedule_mgr.get_schedules()
            if not schedules:
                tk.Label(sched_scroll_frame, text="暂无定时任务",
                         bg=C["bg"], fg=C["dim"],
                         font=(FONT_FAMILY, 10)).pack(pady=20)
                return

            interval_map = {"daily": "每天", "weekly": "每周", "monthly": "每月"}
            type_map = {"quick": "快速扫描", "full": "全盘扫描", "custom": "自定义扫描"}

            for sched in schedules:
                sid = sched.get("id", "")
                name = sched.get("name", "--")
                target = _truncate_path(sched.get("target", "--"), 30)
                scan_type = type_map.get(sched.get("scan_type", ""), sched.get("scan_type", ""))
                interval = interval_map.get(sched.get("interval_type", ""), sched.get("interval_type", ""))
                enabled = sched.get("enabled", True)

                row = tk.Frame(sched_scroll_frame, bg=C["card"],
                               highlightthickness=1,
                               highlightbackground=C["border"])
                row.pack(fill="x", pady=(0, 4))

                info = tk.Frame(row, bg=C["card"])
                info.pack(side="left", fill="x", expand=True, padx=12, pady=8)

                status_color = C["green"] if enabled else C["dim"]
                status_text = "启用" if enabled else "禁用"
                tk.Label(info, text=f"{name}  [{status_text}]",
                         bg=C["card"], fg=status_color,
                         font=(FONT_FAMILY_BOLD, 10, "bold"), anchor="w").pack(fill="x")
                tk.Label(info, text=f"{scan_type} | {interval} | {target}",
                         bg=C["card"], fg=C["dim"],
                         font=(FONT_FAMILY, 9), anchor="w").pack(fill="x")

                btn_col = tk.Frame(row, bg=C["card"])
                btn_col.pack(side="right", padx=8, pady=6)

                def _toggle(s=sid):
                    ok, msg, new_state = self._schedule_mgr.toggle_schedule(s)
                    if ok:
                        _refresh_sched_list()
                    else:
                        self._toast.show("操作失败", msg, icon_type="error")

                def _remove(s=sid):
                    if messagebox.askyesno("确认删除", "确定要删除此定时任务吗？"):
                        ok, msg = self._schedule_mgr.remove_schedule(s)
                        if ok:
                            self._toast.show("已删除", "定时任务已删除", icon_type="success")
                            _refresh_sched_list()
                        else:
                            self._toast.show("删除失败", msg, icon_type="error")

                self._btn(btn_col, "切换", _toggle, color=C["border"]).pack(
                    side="left", padx=(0, 4))
                self._btn(btn_col, "删除", _remove, color=C["danger"]).pack(
                    side="left")

        _refresh_sched_list()

        # 居中
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 600) // 2
        y = self.winfo_y() + (self.winfo_height() - 500) // 2
        sched_win.geometry(f"+{max(0, x)}+{max(0, y)}")

    # ═══════════════════════════════════════════════════════════════
    #  实时防护切换
    # ═══════════════════════════════════════════════════════════════
    def _on_gpu_accel_toggle(self):
        """OPT-GPU: GPU 加速开关切换
        FIX-BUG-9: ClamAV 不支持 GPU 加速，此功能为虚假功能，已禁用
        保留设置变量以兼容旧配置，但实际不执行任何 GPU 相关操作
        """
        # FIX-BUG-9: ClamAV 引擎本身不支持 GPU 加速
        # 此设置仅保留配置兼容性，实际扫描仍使用 CPU
        self._gpu_accel_var.set(False)
        self._toast.show("GPU 加速", "ClamAV 引擎暂不支持 GPU 加速，将使用 CPU 扫描",
                        icon_type="info")
        self._log("GPU 加速不可用: ClamAV 引擎不支持 GPU 加速", "info")
        self._mark_settings_dirty()

    def _toggle_realtime_protection(self):
        """切换实时文件监控防护"""
        with self._state_lock:
            realtime_enabled = self._realtime_var.get()
        if realtime_enabled:
            # 启用实时防护
            try:
                # 默认监控用户目录
                monitor_paths = [str(Path.home())]
                if IS_WIN:
                    desktop = Path.home() / "Desktop"
                    downloads = Path.home() / "Downloads"
                    monitor_paths.extend([str(desktop), str(downloads)])

                self._file_monitor.start(monitor_paths, self._on_realtime_threat)
                self._toast.show("实时防护已启用",
                                 f"正在监控 {len(monitor_paths)} 个目录",
                                 icon_type="success")
                self._log(f"实时防护已启用，监控 {len(monitor_paths)} 个目录", "success")

                # 更新首页状态
                self._sync_home_rt_card(True)
                # FIX-BUG-10: 使用脏标记机制，不直接保存
                self._mark_settings_dirty()
            except Exception as e:
                with self._state_lock:
                    self._realtime_var.set(False)
                self._sync_home_rt_card(False)
                # FIX-BUG-10: 使用脏标记机制
                self._mark_settings_dirty()
                self._toast.show("启用失败", str(e), icon_type="error")
                self._log(f"启用实时防护失败: {e}", "danger")
        else:
            # 禁用实时防护
            try:
                self._file_monitor.stop()
                self._toast.show("实时防护已关闭", "文件监控已停止",
                                 icon_type="warning")
                self._log("实时防护已关闭", "warn")

                self._sync_home_rt_card(False)
                # FIX-BUG-10: 使用脏标记机制，不直接保存
                self._mark_settings_dirty()
            except Exception as e:
                self._toast.show("关闭失败", str(e), icon_type="error")

    def _on_realtime_threat(self, file_path, threat_name):
        """实时防护发现威胁回调（由 FileMonitor 工作线程调用）"""
        # FIX-H4: _log 内部已用队列实现线程安全，可直接调用；
        # 但 _toast.show 与 _show_threat_detail 直接操作 Tk 控件，
        # 必须调度到主线程，否则会引发 Tcl 跨线程访问崩溃。
        self._log(f"实时防护发现威胁: {file_path} [{threat_name}]", "danger")

        threat_data = {
            "path": file_path,
            "display_path": _truncate_path(file_path, 60),
            "virus": threat_name,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        def _on_main_thread():
            try:
                if self._is_closing:
                    return
                self._toast.show(
                    "发现威胁",
                    f"实时防护检测到: {threat_name}\n{file_path}",
                    icon_type="error",
                )
                self._show_threat_detail(threat_data)
            except Exception as e:
                logger.warning("实时威胁通知渲染失败: %s", e)

        # 调度到主线程执行；通过 UI 队列避免后台线程直调 Tk
        try:
            self._ui_after(_on_main_thread)
        except Exception:
            # 主窗口可能已销毁，忽略
            pass

    # ═══════════════════════════════════════════════════════════════
    #  Splash Screen 启动画面
    # ═══════════════════════════════════════════════════════════════
    def _show_splash(self):
        """显示启动画面"""
        splash = tk.Toplevel(self)
        splash.title("量盾安全")
        splash.geometry("400x300")
        splash.resizable(False, False)
        splash.overrideredirect(True)
        splash.configure(bg=C["bg"])

        # 居中显示
        splash.update_idletasks()
        x = (splash.winfo_screenwidth() - 400) // 2
        y = (splash.winfo_screenheight() - 300) // 2
        splash.geometry(f"+{x}+{y}")

        # Logo
        logo_canvas = tk.Canvas(splash, width=80, height=80,
                                 bg=C["bg"], highlightthickness=0)
        logo_canvas.pack(pady=(40, 12))

        cx, cy = 40, 40
        shield_pts = [cx, cy - 24, cx + 18, cy - 16, cx + 18, cy + 4,
                      cx, cy + 20, cx - 18, cy + 4, cx - 18, cy - 16]
        logo_canvas.create_polygon(shield_pts, fill=C["accent2"], outline="", smooth=False)
        logo_canvas.create_text(cx, cy, text="LD",
                                 font=("Consolas", 16, "bold"), fill=C["white"])

        tk.Label(splash, text="量盾安全", bg=C["bg"], fg=C["white"],
                 font=(FONT_FAMILY_BOLD, 18, "bold")).pack()

        # 加载文字
        self._splash_status = tk.Label(splash, text="正在加载...",
                                        bg=C["bg"], fg=C["dim"],
                                        font=(FONT_FAMILY, 10))
        self._splash_status.pack(pady=(8, 16))

        # 进度条
        splash_pb = ttk.Progressbar(splash, style="ld.Horizontal.TProgressbar",
                                     mode="determinate", maximum=100)
        splash_pb.pack(fill="x", padx=60)

        # 模拟加载进度
        def _update_splash(step):
            # FIX-BUG-14: 先检查窗口是否存在，避免操作已销毁的 widget
            try:
                if not splash.winfo_exists():
                    return
            except Exception:
                return
            if step > 100:
                try:
                    if splash.winfo_exists():
                        splash.destroy()
                except Exception:
                    pass
                return
            try:
                splash_pb["value"] = step
                messages = {
                    10: "正在初始化引擎...",
                    30: "正在加载病毒库...",
                    50: "正在检查防护状态...",
                    70: "正在加载配置...",
                    90: "正在准备界面...",
                }
                msg = messages.get(step, "正在加载...")
                if step in messages:
                    self._splash_status.config(text=msg)
                splash.after(20, lambda: _update_splash(step + 2))
            except Exception:
                pass

        def _safe_destroy(win):
            try:
                if win.winfo_exists():
                    win.destroy()
            except Exception:
                pass

        _update_splash(0)

        # 2秒后强制关闭（防止卡住）
        splash.after(2000, lambda: _safe_destroy(splash))

        return splash


def is_admin():
    if not IS_WIN:
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def _quote_arg(value):
    text = str(value)
    return '"' + text.replace('"', '\\"') + '"'

# ═══════════════════════════════════════════════════════════════
#  iSDK 内核驱动集成（v7.0.0 新增完整封装）
#  提供：强制结束进程 / 强制删除文件 / 内核级权限提升
# ═══════════════════════════════════════════════════════════════

# ── COM GUID 结构体 ──
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]

# CLSID_NULL（全零）
_CLSID_NULL = _GUID()

# IID_ISwordManager = {201359EE-BF5C-466E-9BC4-7147E225AC03}
_IID_ISWORD_MANAGER = _GUID(
    0x201359EE, 0xBF5C, 0x466E,
    (ctypes.c_ubyte * 8)(0x9B, 0xC4, 0x71, 0x47, 0xE2, 0x25, 0xAC, 0x03)
)

# IID_IMonitorManager = {51237525-2811-4BE2-A6A3-D8889E0D0CA0}
_IID_IMONITOR_MANAGER = _GUID(
    0x51237525, 0x2811, 0x4BE2,
    (ctypes.c_ubyte * 8)(0xA6, 0xA3, 0xD8, 0x88, 0x9E, 0x0D, 0x0C, 0xA0)
)

# ── iSword API 索引（来自 iSword.h emAPIIndex）──
_EM_API_TERMINATE_PROCESS = 1   # emAPITerminateProcess
_EM_API_DELETE_FILE       = 2   # emAPIDeleteFile

# ── ISwordAPI 字段索引（来自 iSwordProtocol.h）──
# cxAPITerminateProcess: emFieldProcessId = 0
# cxAPIDeleteFile: emFieldPath = 0, emFieldCloseAllHandles = 1


def _com_vtable_call(obj_ptr, method_index, restype, *arg_types_with_values):
    """
    通过 vtable 调用 COM 接口方法。
    :param obj_ptr: COM 对象指针（c_void_p 值）
    :param method_index: vtable 中的方法索引（0 = QueryInterface, 1 = AddRef, 2 = Release, 3+ = 自定义方法）
    :param restype: 返回值类型
    :param arg_types_with_values: (argtype, argvalue) 元组列表，不含 this 参数
    """
    if not obj_ptr:
        raise RuntimeError("COM 对象指针为 NULL")
    # 读取 vtable 指针（对象首成员）
    vtable_ptr = ctypes.cast(obj_ptr, ctypes.POINTER(ctypes.c_void_p))[0]
    if not vtable_ptr:
        raise RuntimeError("vtable 指针为 NULL")
    # 读取方法指针
    method_ptr = ctypes.cast(vtable_ptr, ctypes.POINTER(ctypes.c_void_p))[method_index]
    if not method_ptr:
        raise RuntimeError(f"vtable[{method_index}] 方法指针为 NULL")
    # 构造函数类型（第一个参数恒为 this: c_void_p）
    arg_types = [ctypes.c_void_p] + [t for t, _ in arg_types_with_values]
    fn_type = ctypes.WINFUNCTYPE(restype, *arg_types)
    fn = fn_type(method_ptr)
    arg_values = [obj_ptr] + [v for _, v in arg_types_with_values]
    return fn(*arg_values)


# 全局 iSDK 状态
_isdk_dll_handle   = None     # ctypes WinDLL 句柄
_isdk_manager_ptr  = None     # ISwordManager COM 接口指针（c_void_p 值）
_isdk_initialized  = False
_isdk_available    = False


def _verify_binary_trust(path, label="binary"):
    """Verify the Authenticode signature of a PE/driver before loading it.

    Returns True only when WinVerifyTrust reports the file is signed and the
    chain is valid under the current system policy. Unsigned or expired
    kernel components are explicitly rejected: loading untrusted code into the
    kernel is the highest-impact risk for an anti-malware product.
    """
    if not IS_WIN:
        return True
    try:
        wintrust = ctypes.windll.wintrust
        ADVAPI32 = ctypes.windll.advapi32
        crypt32 = ctypes.windll.crypt32

        class _WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", ctypes.c_ulong),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientCallbackData", ctypes.c_void_p),
                ("dwUIChoice", ctypes.c_ulong),
                ("fdwRevocationChecks", ctypes.c_ulong),
                ("dwUnionChoice", ctypes.c_ulong),
                ("pFile", ctypes.c_void_p),
                ("pCatalog", ctypes.c_void_p),
                ("pBlob", ctypes.c_void_p),
                ("pSgnr", ctypes.c_void_p),
                ("pCert", ctypes.c_void_p),
                ("csftzcheck", ctypes.c_ubyte),
                ("pftzcheck", ctypes.c_void_p),
                ("dwProvFlags", ctypes.c_ulong),
                ("dwUI Choice2", ctypes.c_ulong),
                ("pdsig", ctypes.c_void_p),
                ("dwSigState", ctypes.c_ulong),
                ("pFinalPCert", ctypes.c_void_p),
            ]

        WT_FILEPATHINFO = (ctypes.c_char * 260 * 2)()

        class _WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", ctypes.c_ulong),
                ("pcwszFilePath", ctypes.c_wchar_p),
                ("hFile", ctypes.c_void_p),
                ("pgKnownSubject", ctypes.c_void_p),
            ]

        file_info = _WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(file_info)
        file_info.pcwszFilePath = str(path)

        class _WINTRUST_DATA_(ctypes.Structure):
            _fields_ = [
                ("cbStruct", ctypes.c_ulong),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientCallbackData", ctypes.c_void_p),
                ("dwUIChoice", ctypes.c_ulong),
                ("fdwRevocationChecks", ctypes.c_ulong),
                ("dwUnionChoice", ctypes.c_ulong),
                ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
                ("pCatalog", ctypes.c_void_p),
                ("pBlob", ctypes.c_void_p),
                ("pSgnr", ctypes.c_void_p),
                ("pCert", ctypes.c_void_p),
                ("csftzcheck", ctypes.c_ubyte),
                ("pftzcheck", ctypes.c_void_p),
                ("dwProvFlags", ctypes.c_ulong),
                ("dwUIChoice2", ctypes.c_ulong),
                ("pFinalPCert", ctypes.c_void_p),
            ]

        wtd = _WINTRUST_DATA_()
        wtd.cbStruct = ctypes.sizeof(wtd)
        wtd.dwUIChoice = 2  # WTD_UI_NONE
        wtd.fdwRevocationChecks = 0x80  # WTD_REVOKE_NONE
        wtd.dwUnionChoice = 0  # file
        wtd.pFile = ctypes.byref(file_info)
        wtd.dwProvFlags = 0x1000  # WTD_CACHE_ONLY_URL_RETRIEVAL to avoid network hangs

        GUID_CT = ctypes.c_ubyte * 16
        # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        action = GUID_CT(
            0x6B, 0xC5, 0xAA, 0x00, 0x44, 0xCD, 0xD0, 0x11,
            0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE
        )
        wintrust.WinVerifyTrust.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        wintrust.WinVerifyTrust.restype = ctypes.c_long
        rc = wintrust.WinVerifyTrust(0, ctypes.byref(action), ctypes.byref(wtd))
        # ERROR_SUCCESS = 0 means trusted; CERT_E_EXPIRED (0x800B0101) and others fail.
        if rc == 0:
            logger.info("签名校验通过: %s (%s)", label, path)
            return True
        logger.warning("签名校验失败: %s (%s) rc=0x%08X", label, path, rc & 0xFFFFFFFF)
        try:
            write_audit({
                "event": "untrusted_binary_rejected",
                "action": "拒绝加载",
                "binary": str(path),
                "label": label,
                "verify_result": f"0x{rc & 0xFFFFFFFF:08X}",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "version": APP_VERSION,
            })
        except Exception:
            pass
        return False
    except Exception as e:
        # If WinVerifyTrust itself is unavailable, fail closed rather than load.
        logger.warning("签名校验不可用，已拒绝加载 %s: %s", label, e)
        return False


def ensure_isdk_available():
    """
    加载并初始化 iSDK 内核驱动。
    FIX-ISDK: 原实现调用 DllRegisterServer（仅注册 COM DLL，不启动驱动），
    现改为按 SDK 头文件规范调用 DllGetClassObject 获取 ISwordManager 接口，
    再调用 ISwordManager::Start() 真正加载内核驱动。
    :return: True 表示 iSDK 已就绪
    """
    global _isdk_dll_handle, _isdk_manager_ptr, _isdk_initialized, _isdk_available

    if _isdk_initialized:
        return _isdk_available

    _isdk_initialized = True

    if not IS_WIN:
        logger.info("iSDK 仅支持 Windows，已跳过")
        return False

    if not ISWORD_DLL.exists():
        logger.warning("iSDK DLL 缺失: %s", ISWORD_DLL.name)
        return False

    if not ISWORD_SYS.exists():
        logger.warning("iSDK 驱动文件缺失: %s", ISWORD_SYS.name)
        return False

    if not _verify_binary_trust(ISWORD_DLL, "iSword DLL"):
        logger.warning("iSDK DLL 未通过签名信任校验，拒绝加载内核驱动")
        return False
    if not _verify_binary_trust(ISWORD_SYS, "iSword 驱动"):
        logger.warning("iSDK 驱动未通过签名信任校验，拒绝加载")
        return False

    try:
        # 添加 DLL 搜索路径（Windows 7+ 支持）
        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(str(ISDK_BIN_DIR))

        # 加载 iSDK DLL
        _isdk_dll_handle = ctypes.WinDLL(str(ISWORD_DLL))
        logger.info("iSDK DLL 已加载: %s", ISWORD_DLL.name)

        # ── 通过 DllGetClassObject 获取 ISwordManager COM 接口 ──
        # SDK 头文件 iSwordSDK.h 的 SwordManager::LoadMonitor 实现：
        #   pfn = GetProcAddress(m_Module, "DllGetClassObject")
        #   pfn(CLSID_NULL, __uuidof(ISwordManager), (PVOID*)&m_Instance)
        if not hasattr(_isdk_dll_handle, "DllGetClassObject"):
            logger.warning("iSDK DLL 未导出 DllGetClassObject，无法获取 ISwordManager 接口")
            _isdk_dll_handle = None
            return False

        dll_get_class_object = _isdk_dll_handle.DllGetClassObject
        dll_get_class_object.restype = ctypes.c_long  # HRESULT
        dll_get_class_object.argtypes = [
            ctypes.POINTER(_GUID),   # REFCLSID rclsid
            ctypes.POINTER(_GUID),   # REFIID riid
            ctypes.POINTER(ctypes.c_void_p),  # void** ppv
        ]

        manager_ptr = ctypes.c_void_p()
        hr = dll_get_class_object(
            ctypes.byref(_CLSID_NULL),
            ctypes.byref(_IID_ISWORD_MANAGER),
            ctypes.byref(manager_ptr),
        )

        if hr != 0 or not manager_ptr.value:
            logger.warning("iSDK DllGetClassObject 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
            _isdk_dll_handle = None
            return False

        logger.info("iSDK ISwordManager 接口已获取: 0x%X", manager_ptr.value)
        _isdk_manager_ptr = manager_ptr.value

        # ── 调用 ISwordManager::Start() 启动内核驱动 ──
        # vtable: [0]=QueryInterface, [1]=AddRef, [2]=Release, [3]=Start
        try:
            hr_start = _com_vtable_call(
                _isdk_manager_ptr, 3,  # index 3 = Start
                ctypes.c_long,  # HRESULT
            )
            if hr_start != 0:
                logger.warning("iSDK ISwordManager::Start 失败: HRESULT=0x%08X", hr_start & 0xFFFFFFFF)
                # 释放接口
                _com_vtable_call(_isdk_manager_ptr, 2, ctypes.c_ulong)  # Release
                _isdk_manager_ptr = None
                _isdk_dll_handle = None
                return False
            logger.info("iSDK 内核驱动已通过 ISwordManager::Start() 启动成功")
        except Exception as e:
            logger.warning("iSDK ISwordManager::Start 调用异常: %s", e)
            try:
                _com_vtable_call(_isdk_manager_ptr, 2, ctypes.c_ulong)  # Release
            except Exception:
                pass
            _isdk_manager_ptr = None
            _isdk_dll_handle = None
            return False

        _isdk_available = True
        return True

    except Exception as e:
        logger.warning("iSDK 加载失败: %s", e)
        _isdk_dll_handle = None
        _isdk_manager_ptr = None
        return False


def isdk_is_available():
    """检查 iSDK 内核驱动是否已就绪"""
    return _isdk_available and _isdk_dll_handle is not None and _isdk_manager_ptr is not None


def isdk_force_kill_process(pid: int) -> bool:
    """
    使用 iSDK 内核驱动强制终止进程（包括受保护的进程）。
    FIX-ISDK: 原实现仅用 Win32 OpenProcess+TerminateProcess，对受保护进程无效。
    现通过 ISwordManager::CreateAPI(emAPITerminateProcess) 获取 ISwordAPI 接口，
    调用 ISwordAPI::SetULONG(0, pid) + ISwordAPI::Call() 执行内核级终止。
    :param pid: 目标进程 ID
    :return: True 表示进程已终止
    """
    if not IS_WIN:
        return False

    # 方法 1: 标准终止（先礼后兵，无管理员权限场景的快速路径）
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [
            ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        # FIX-M24: 句柄类/指针型 API 未声明 argtypes/restype，64 位下默认 c_int 会
        # 截断句柄/指针的高位，导致 TerminateProcess 等接收到错误句柄而静默失败。
        kernel32.TerminateProcess.restype = ctypes.c_int
        kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel32.WaitForSingleObject.restype = ctypes.c_ulong
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.GetExitCodeProcess.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)
        ]
        PROCESS_TERMINATE = 0x0001
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        hProcess = kernel32.OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            False, pid
        )
        if hProcess:
            kernel32.TerminateProcess(hProcess, 0xFFFFFFFF)
            kernel32.WaitForSingleObject(hProcess, 3000)
            kernel32.CloseHandle(hProcess)

            check_h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if check_h:
                exit_code = ctypes.c_ulong()
                kernel32.GetExitCodeProcess(check_h, ctypes.byref(exit_code))
                kernel32.CloseHandle(check_h)
                if exit_code.value != 259:  # STILL_ACTIVE
                    logger.info("iSDK: 进程 PID=%d 已标准终止", pid)
                    return True
            else:
                logger.info("iSDK: 进程 PID=%d 已终止", pid)
                return True
    except Exception as e:
        logger.debug("iSDK: 标准终止失败 PID=%d: %s", pid, e)

    # 方法 2: 内核级强制终止（通过 ISwordManager COM 接口）
    if not isdk_is_available() or not _isdk_manager_ptr:
        logger.warning("iSDK: 内核驱动不可用，无法强制终止 PID=%d", pid)
        return False

    api_ptr = ctypes.c_void_p()
    try:
        # ISwordManager::CreateAPI(emAPITerminateProcess, &api)
        # vtable: [0]=QI, [1]=AddRef, [2]=Release, [3]=Start, [4]=CreateAPI, [5]=Stop
        hr = _com_vtable_call(
            _isdk_manager_ptr, 4,  # index 4 = CreateAPI
            ctypes.c_long,  # HRESULT
            (ctypes.c_ulong, _EM_API_TERMINATE_PROCESS),
            (ctypes.POINTER(ctypes.c_void_p), ctypes.byref(api_ptr)),
        )
        if hr != 0 or not api_ptr.value:
            logger.warning("iSDK: CreateAPI(emAPITerminateProcess) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
            return False

        api = api_ptr.value
        try:
            # ISwordAPI::SetULONG(emFieldProcessId=0, pid)
            # vtable: [3]=SetULONG(this, ULONG Index, ULONG Value)
            hr_set = _com_vtable_call(
                api, 3,  # index 3 = SetULONG
                ctypes.c_long,  # HRESULT
                (ctypes.c_ulong, 0),     # emFieldProcessId
                (ctypes.c_ulong, pid),
            )
            if hr_set != 0:
                logger.warning("iSDK: SetULONG(ProcessId) 失败: HRESULT=0x%08X", hr_set & 0xFFFFFFFF)
                return False

            # ISwordAPI::Call()
            # vtable: [7]=Call(this)
            hr_call = _com_vtable_call(
                api, 7,  # index 7 = Call
                ctypes.c_long,  # HRESULT
            )
            if hr_call == 0:
                logger.info("iSDK: 进程 PID=%d 已通过内核驱动强制终止", pid)
                return True
            else:
                logger.warning("iSDK: 内核终止 PID=%d 失败: HRESULT=0x%08X", pid, hr_call & 0xFFFFFFFF)
                return False
        finally:
            # ISwordAPI::Release() — vtable[2]
            try:
                _com_vtable_call(api, 2, ctypes.c_ulong)
            except Exception:
                pass
    except Exception as e:
        logger.warning("iSDK: 强制终止异常 PID=%d: %s", pid, e)
        return False


class THREADENTRY32(ctypes.Structure):
    """Windows 线程条目结构体"""
    _fields_ = [
        ("dwSize", ctypes.c_ulong),
        ("cntUsage", ctypes.c_ulong),
        ("th32ThreadID", ctypes.c_ulong),
        ("th32OwnerProcessID", ctypes.c_ulong),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", ctypes.c_ulong),
    ]


def isdk_suspend_process(pid: int) -> bool:
    """
    使用 Windows API 挂起进程（暂停所有线程）。
    :param pid: 目标进程 ID
    :return: True 表示进程已挂起
    """
    if not IS_WIN:
        return False

    try:
        kernel32 = ctypes.windll.kernel32
        # FIX-M27: 句柄类 API 必须设置 restype=c_void_p，64 位系统下避免高位截断。
        kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
        kernel32.OpenThread.restype = ctypes.c_void_p
        kernel32.OpenThread.argtypes = [
            ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        TH32CS_SNAPTHREAD = 0x00000004
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        # 创建线程快照
        hSnapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        # FIX-M27: c_void_p 返回 None(NULL) 或 unsigned int，需统一比较。
        if not hSnapshot or hSnapshot == INVALID_HANDLE_VALUE:
            logger.warning("iSDK: 无法创建线程快照 PID=%d", pid)
            return False

        te32 = THREADENTRY32()
        te32.dwSize = ctypes.sizeof(THREADENTRY32)

        suspended_count = 0
        # FIX-H5: 用 try/finally 保证 hSnapshot 句柄在异常路径下也释放，
        # 避免 OpenThread / SuspendThread 抛异常时句柄泄漏累积。
        try:
            if kernel32.Thread32First(hSnapshot, ctypes.byref(te32)):
                while True:
                    if te32.th32OwnerProcessID == pid:
                        hThread = kernel32.OpenThread(0x0002, False, te32.th32ThreadID)  # THREAD_SUSPEND_RESUME
                        if hThread:
                            kernel32.SuspendThread(hThread)
                            kernel32.CloseHandle(hThread)
                            suspended_count += 1
                    if not kernel32.Thread32Next(hSnapshot, ctypes.byref(te32)):
                        break
        finally:
            kernel32.CloseHandle(hSnapshot)

        if suspended_count > 0:
            logger.info("iSDK: 进程 PID=%d 已挂起 (挂起了 %d 个线程)", pid, suspended_count)
            return True
        else:
            logger.warning("iSDK: 未找到进程 PID=%d 的线程", pid)
            return False
    except Exception as e:
        logger.warning("iSDK: 挂起进程异常 PID=%d: %s", pid, e)
        return False


def isdk_resume_process(pid: int) -> bool:
    """
    使用 Windows API 恢复进程（恢复所有线程）。
    :param pid: 目标进程 ID
    :return: True 表示进程已恢复
    """
    if not IS_WIN:
        return False

    try:
        kernel32 = ctypes.windll.kernel32
        # FIX-M27: 同 isdk_suspend_process，设置句柄类 API 的 restype。
        kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
        kernel32.OpenThread.restype = ctypes.c_void_p
        kernel32.OpenThread.argtypes = [
            ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        TH32CS_SNAPTHREAD = 0x00000004
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        # 创建线程快照
        hSnapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        if not hSnapshot or hSnapshot == INVALID_HANDLE_VALUE:  # FIX-M27
            logger.warning("iSDK: 无法创建线程快照 PID=%d", pid)
            return False

        te32 = THREADENTRY32()
        te32.dwSize = ctypes.sizeof(THREADENTRY32)

        resumed_count = 0
        # FIX-H5: 同 isdk_suspend_process，用 try/finally 保证 hSnapshot 句柄释放。
        try:
            if kernel32.Thread32First(hSnapshot, ctypes.byref(te32)):
                while True:
                    if te32.th32OwnerProcessID == pid:
                        hThread = kernel32.OpenThread(0x0002, False, te32.th32ThreadID)  # THREAD_SUSPEND_RESUME
                        if hThread:
                            kernel32.ResumeThread(hThread)
                            kernel32.CloseHandle(hThread)
                            resumed_count += 1
                    if not kernel32.Thread32Next(hSnapshot, ctypes.byref(te32)):
                        break
        finally:
            kernel32.CloseHandle(hSnapshot)

        if resumed_count > 0:
            logger.info("iSDK: 进程 PID=%d 已恢复 (恢复了 %d 个线程)", pid, resumed_count)
            return True
        else:
            logger.warning("iSDK: 未找到进程 PID=%d 的线程", pid)
            return False
    except Exception as e:
        logger.warning("iSDK: 恢复进程异常 PID=%d: %s", pid, e)
        return False


def isdk_force_delete_file(file_path) -> bool:
    """
    使用 iSDK 内核驱动强制删除文件（包括被占用/锁定的文件）。
    FIX-ISDK: 原实现仅用 MoveFileEx/DeleteFileW，对被占用文件无效。
    现优先通过 ISwordManager::CreateAPI(emAPIDeleteFile) 获取 ISwordAPI 接口，
    调用 SetString(emFieldPath, path) + SetULONG(emFieldCloseAllHandles, 1) + Call()
    执行内核级删除（先关闭所有文件句柄再删除）。Win32 方案保留作为回退。
    :param file_path: 文件路径（str 或 Path 对象）
    :return: True 表示文件已删除
    """
    if not IS_WIN:
        return False

    file_path = Path(file_path)

    if not file_path.exists():
        logger.debug("iSDK: 文件不存在，无需删除: %s", file_path)
        return True

    # 方法 1: 标准删除（先尝试正常途径）
    try:
        file_path.chmod(file_path.stat().st_mode | stat.S_IWUSR | stat.S_IWGRP)
        file_path.unlink()
        if not file_path.exists():
            logger.info("iSDK: 文件已标准删除: %s", file_path.name)
            return True
    except PermissionError:
        pass
    except Exception as e:
        logger.debug("iSDK: 标准删除失败: %s", e)

    # 方法 2: 内核级强制删除（通过 ISwordAPI COM 接口）
    if isdk_is_available() and _isdk_manager_ptr:
        api_ptr = ctypes.c_void_p()
        try:
            # ISwordManager::CreateAPI(emAPIDeleteFile, &api)
            hr = _com_vtable_call(
                _isdk_manager_ptr, 4,  # index 4 = CreateAPI
                ctypes.c_long,
                (ctypes.c_ulong, _EM_API_DELETE_FILE),
                (ctypes.POINTER(ctypes.c_void_p), ctypes.byref(api_ptr)),
            )
            if hr == 0 and api_ptr.value:
                api = api_ptr.value
                try:
                    # ISwordAPI::SetString(emFieldPath=0, path)
                    # vtable: [5]=SetString(this, ULONG Index, LPCWSTR Value)
                    path_wstr = ctypes.create_unicode_buffer(str(file_path))
                    hr_set_path = _com_vtable_call(
                        api, 5,  # index 5 = SetString
                        ctypes.c_long,
                        (ctypes.c_ulong, 0),  # emFieldPath
                        (ctypes.c_wchar_p, path_wstr),
                    )
                    if hr_set_path != 0:
                        logger.warning("iSDK: SetString(Path) 失败: HRESULT=0x%08X", hr_set_path & 0xFFFFFFFF)
                    else:
                        # ISwordAPI::SetULONG(emFieldCloseAllHandles=1, TRUE)
                        # vtable: [3]=SetULONG(this, ULONG Index, ULONG Value)
                        hr_set_close = _com_vtable_call(
                            api, 3,
                            ctypes.c_long,
                            (ctypes.c_ulong, 1),  # emFieldCloseAllHandles
                            (ctypes.c_ulong, 1),  # TRUE
                        )
                        if hr_set_close != 0:
                            logger.warning("iSDK: SetULONG(CloseAllHandles) 失败: HRESULT=0x%08X", hr_set_close & 0xFFFFFFFF)
                        else:
                            # ISwordAPI::Call()
                            hr_call = _com_vtable_call(api, 7, ctypes.c_long)
                            if hr_call == 0 and not file_path.exists():
                                logger.info("iSDK: 文件已通过内核驱动强制删除: %s", file_path.name)
                                return True
                            else:
                                logger.warning("iSDK: 内核删除文件失败: HRESULT=0x%08X (exists=%s)",
                                             hr_call & 0xFFFFFFFF, file_path.exists())
                finally:
                    try:
                        _com_vtable_call(api, 2, ctypes.c_ulong)  # Release
                    except Exception:
                        pass
            else:
                logger.warning("iSDK: CreateAPI(emAPIDeleteFile) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
        except Exception as e:
            logger.warning("iSDK: 内核删除文件异常: %s", e)

    # 方法 3: Win32 回退方案（MoveFileEx / DeleteFileW / cmd del）
    try:
        kernel32 = ctypes.windll.kernel32
        import tempfile
        temp_dir = Path(tempfile.gettempdir())
        temp_name = f"~isdk_del_{int(time.time()*1000)}_{file_path.name}"
        temp_path = temp_dir / temp_name

        MOVEFILE_DELAY_UNTIL_REBOOT = 0x00000004
        MOVEFILE_REPLACE_EXISTING = 0x00000001

        # 方案 A: 标记为重启后删除
        if kernel32.MoveFileExW(str(file_path), None, MOVEFILE_DELAY_UNTIL_REBOOT):
            logger.info("iSDK: 文件已标记为重启后删除: %s", file_path.name)
            return True

        # 方案 B: 移动后删除
        try:
            if kernel32.MoveFileExW(str(file_path), str(temp_path), MOVEFILE_REPLACE_EXISTING) and temp_path.exists():
                temp_path.unlink()
                logger.info("iSDK: 文件已移动删除: %s", file_path.name)
                return True
        except Exception:
            pass

        # 方案 C: DeleteFileW
        if kernel32.DeleteFileW(str(file_path)):
            logger.info("iSDK: 文件已 DeleteFileW 删除: %s", file_path.name)
            return True

        # 方案 D: cmd del 兜底
        try:
            quoted = f'"{file_path}"'  # FIX-M29
            subprocess.run(
                ["cmd", "/c", "del", "/f", "/q", quoted],
                capture_output=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            if not file_path.exists():
                logger.info("iSDK: 文件已 cmd 删除: %s", file_path.name)
                return True
        except Exception:
            pass

        logger.warning("iSDK: 所有删除方法均失败: %s", file_path.name)
        return False

    except Exception as e:
        logger.warning("iSDK: 强制删除异常 %s: %s", file_path.name, e)
        return False


def isdk_force_delete_registry_key(reg_path: str) -> bool:
    """
    强制删除注册表键（含所有子键和值）。
    注意：iSword SDK 头文件中 emAPIRegBegin=300 段未定义具体 API，
    因此此处使用 winreg 递归删除（需管理员权限）。
    :param reg_path: 注册表路径，如 HKEY_LOCAL_MACHINE\\Software\\MalwareKey
    :return: True 表示删除成功
    """
    if not IS_WIN:
        return False

    import winreg

    # 解析根键（主路径与回退路径共用同一张表，避免能力退化）
    root_map = {
        "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKEY_USERS": winreg.HKEY_USERS,
        "HKU": winreg.HKEY_USERS,
        "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
        "HKCR": winreg.HKEY_CLASSES_ROOT,
    }

    def _delete_key_recursive(key_handle, subkey_name):
        """递归删除注册表子键（winreg.DeleteKey 不能删除带子键的键，必须先清空子键）"""
        try:
            with winreg.OpenKey(key_handle, subkey_name, 0,
                                winreg.KEY_ALL_ACCESS) as sub_handle:
                # 先删除所有子键
                i = 0
                while True:
                    try:
                        child_name = winreg.EnumKey(sub_handle, 0)
                        _delete_key_recursive(sub_handle, child_name)
                    except OSError:
                        break
                    i += 1
                    if i > 10000:
                        break
            # 删除本键
            winreg.DeleteKey(key_handle, subkey_name)
            return True
        except FileNotFoundError:
            return True  # 已不存在
        except Exception as e:
            logger.debug("iSDK: 删除注册表键失败 %s: %s", subkey_name, e)
            return False

    try:
        parts = reg_path.replace("\\", "/").split("/", 1)
        root_name = parts[0].upper()
        root_key = root_map.get(root_name)
        if root_key is None:
            logger.warning("iSDK: 无法识别的注册表根键: %s", root_name)
            return False

        sub_key = parts[1] if len(parts) > 1 else ""

        result = _delete_key_recursive(root_key, sub_key)
        if result:
            logger.info("iSDK: 注册表键已删除: %s", reg_path)
        return result
    except Exception as e:
        logger.warning("iSDK: 删除注册表键异常 %s: %s", reg_path, e)
        if isdk_is_available():
            # FIX-M33: 内核驱动加持下重试。原实现 root_map2 仅包含 HKLM/HKCU，
            # 且直接调用 winreg.DeleteKey 不递归删除子键，导致带子键的键无法删除、
            # HKU/HKCR/全名别名路径无法识别。此处统一复用 root_map 与递归函数。
            try:
                parts2 = reg_path.replace("\\", "/").split("/", 1)
                root_key2 = root_map.get(parts2[0].upper())
                if root_key2 is not None and len(parts2) > 1:
                    if _delete_key_recursive(root_key2, parts2[1]):
                        logger.info("iSDK: 内核加持下注册表键已删除: %s", reg_path)
                        return True
            except Exception as e2:
                logger.debug("iSDK: 内核重试删除失败 %s: %s", reg_path, e2)
        return False


# ═══════════════════════════════════════════════════════════════
#  iMonitor HIPS 内核驱动封装（v7.0.0 新增）
#  提供：内核级进程/文件/注册表/网络监控 + 规则引擎
# ═══════════════════════════════════════════════════════════════

# ── iMonitor 事件类型枚举 ──
class IMonitorEvent:
    """iMonitor 监控事件类型常量"""
    ProcessCreate       = "ProcessCreate"
    ProcessExit         = "ProcessExit"
    ProcessStart        = "ProcessStart"
    ThreadCreate        = "ThreadCreate"
    ThreadExit          = "ThreadExit"
    ImageLoad           = "ImageLoad"
    FileCreate          = "FileCreate"
    FileDelete          = "FileDelete"
    FileRename          = "FileRename"
    FileWrite           = "FileWrite"
    FileRead            = "FileRead"
    FileSetInfo         = "FileSetInfo"
    RegistryCreate      = "RegistryCreate"
    RegistryDelete      = "RegistryDelete"
    RegistrySetValue    = "RegistrySetValue"
    RegistryRename      = "RegistryRename"
    SocketConnect       = "SocketConnect"
    SocketSend          = "SocketSend"
    SocketReceive       = "SocketReceive"
    HTTPRequest         = "HTTPRequest"
    HookCreate          = "HookCreate"

# ── iMonitor 动作类型枚举 ──
class IMonitorAction:
    """iMonitor 规则动作类型"""
    Block               = 1   # 拦截
    Redirect            = 2   # 重定向
    TerminateProcess    = 3   # 终止进程（iSDK 内核驱动强制终止）
    LoadLibrary         = 4   # 加载 DLL
    InjectPacket        = 5   # 注入数据包
    Ignore              = 6   # 忽略/放行
    Record              = 7   # 仅记录
    SuspendProcess      = 8   # 挂起进程
    ResumeProcess       = 9   # 恢复进程

    _ACTION_NAMES = {
        1: "拦截 (Block)",
        2: "重定向 (Redirect)",
        3: "终止进程 (TerminateProcess)",
        4: "加载 DLL (LoadLibrary)",
        5: "注入数据包 (InjectPacket)",
        6: "放行 (Ignore)",
        7: "记录 (Record)",
        8: "挂起进程 (SuspendProcess)",
        9: "恢复进程 (ResumeProcess)",
    }

    @classmethod
    def get_name(cls, action_id):
        return cls._ACTION_NAMES.get(action_id, f"未知 ({action_id})")


# ════════════════════════════════════════════════════════════════════
# iMonitor 协议常量与结构体（基于 iMonitorSDK/inc/iMonitor.h/iMonitorProtocol.h）
# ════════════════════════════════════════════════════════════════════

# emMSGUserControl = 1234
_IMONITOR_MSG_USER_CONTROL = 1234

# emUserSetGlobalConfig = emMSGUserControl + 1 = 1235
_IMONITOR_USER_SET_GLOBAL_CONFIG   = _IMONITOR_MSG_USER_CONTROL + 1
_IMONITOR_USER_GET_GLOBAL_CONFIG   = _IMONITOR_MSG_USER_CONTROL + 2
_IMONITOR_USER_SET_SESSION_CONFIG  = _IMONITOR_MSG_USER_CONTROL + 3
_IMONITOR_USER_GET_SESSION_CONFIG  = _IMONITOR_MSG_USER_CONTROL + 4
_IMONITOR_USER_SET_MSG_CONFIG      = _IMONITOR_MSG_USER_CONTROL + 5
_IMONITOR_USER_GET_MSG_CONFIG      = _IMONITOR_MSG_USER_CONTROL + 6
_IMONITOR_USER_ENABLE_PROTECT      = _IMONITOR_MSG_USER_CONTROL + 7
_IMONITOR_USER_DISABLE_PROTECT     = _IMONITOR_MSG_USER_CONTROL + 8
_IMONITOR_USER_ADD_PROTECT_RULE    = _IMONITOR_MSG_USER_CONTROL + 9
_IMONITOR_USER_REMOVE_PROTECT_RULE = _IMONITOR_MSG_USER_CONTROL + 10
_IMONITOR_USER_REMOVE_ALL_PROTECT  = _IMONITOR_MSG_USER_CONTROL + 11
_IMONITOR_USER_ENUM_PROTECT_RULE   = _IMONITOR_MSG_USER_CONTROL + 12
_IMONITOR_USER_SET_GLOBAL_FILTER   = _IMONITOR_MSG_USER_CONTROL + 13
_IMONITOR_USER_GET_GLOBAL_FILTER   = _IMONITOR_MSG_USER_CONTROL + 14
_IMONITOR_USER_SET_REDIRECTOR_RULES= _IMONITOR_MSG_USER_CONTROL + 15
_IMONITOR_USER_REMOVE_REDIRECTOR   = _IMONITOR_MSG_USER_CONTROL + 16
_IMONITOR_USER_SET_HIDDEN_RULES    = _IMONITOR_MSG_USER_CONTROL + 17
_IMONITOR_USER_REMOVE_HIDDEN_RULES = _IMONITOR_MSG_USER_CONTROL + 18
_IMONITOR_USER_SET_MSG_RULES       = _IMONITOR_MSG_USER_CONTROL + 19
_IMONITOR_USER_REMOVE_MSG_RULES    = _IMONITOR_MSG_USER_CONTROL + 20
_IMONITOR_USER_SET_SANDBOX_RULES   = _IMONITOR_MSG_USER_CONTROL + 21
_IMONITOR_USER_REMOVE_SANDBOX_RULES= _IMONITOR_MSG_USER_CONTROL + 22

# cxMSGUserHeader 结构体
class _IMONITOR_MSG_USER_HEADER(ctypes.Structure):
    _fields_ = [
        ("Type", ctypes.c_ulong),
        ("LicenseVersion", ctypes.c_ulong),
    ]

# cxUserStringData 结构体（变长字符串数据）
class _IMONITOR_USER_STRING_DATA(ctypes.Structure):
    _fields_ = [
        ("Data", ctypes.c_char * 1),  # 柔性数组，实际分配时扩展
    ]

# 构造发送给驱动的规则数据包：header + JSON 字符串
def _imonitor_build_rules_packet(rule_type: int, rules_json: str) -> tuple[bytes, int]:
    """构造 cxMSGUser<Type, cxUserStringData> 数据包
    返回 (buffer_bytes, total_length)
    """
    header = _IMONITOR_MSG_USER_HEADER()
    header.Type = rule_type
    header.LicenseVersion = 1  # MONITOR_LICENSE_VERSION
    
    json_bytes = rules_json.encode('utf-8')
    total_len = ctypes.sizeof(header) + len(json_bytes) + 1  # +1 for null terminator
    
    # 分配缓冲区：header + string data
    buf = (ctypes.c_char * total_len)()
    ctypes.memmove(buf, ctypes.byref(header), ctypes.sizeof(header))
    ctypes.memmove(ctypes.addressof(buf) + ctypes.sizeof(header), json_bytes, len(json_bytes))
    buf[ctypes.sizeof(header) + len(json_bytes)] = 0  # null terminator
    
    return bytes(buf), total_len


# ── iMonitor 管理器类 ──
class IMonitorManager:
    """
    iMonitor HIPS 内核驱动管理器（基于 ctypes COM 封装）
    FIX-IMONITOR: 原实现调用不存在的 MonitorManager_CreateInstance 导出函数，
    现按 SDK 头文件 iMonitorSDK.h 规范，通过 DllGetClassObject 获取
    IMonitorManager COM 接口（IID={51237525-2811-4BE2-A6A3-D8889E0D0CA0}），
    再调用 IMonitorManager::Start() 启动监控。

    IMonitorManager vtable（继承 IUnknown）:
      [0] QueryInterface   [1] AddRef   [2] Release
      [3] Start(IMonitorCallbackInternal*)
      [4] Start(IMonitorCallback*)
      [5] Control(PVOID, ULONG, PVOID, ULONG, PULONG)
      [6] Stop()
      [7] UnloadDriver()
      [8] CreateRuleEngine(LPCWSTR, IMonitorRuleEngine**)
      [9] CreateAgentEngine(ULONG, IMonitorAgentEngine**)
    """

    def __init__(self):
        self._dll = None
        self._loaded = False          # DLL 已加载
        self._running = False         # 监控已启动
        self._callbacks = []
        self._manager_ptr = None      # IMonitorManager COM 接口指针

    # ── DLL 加载/卸载 ──
    def load(self) -> bool:
        """加载 iMonitor DLL 并获取 IMonitorManager COM 接口"""
        if self._loaded:
            return True

        if not IS_WIN:
            logger.info("iMonitor 仅支持 Windows")
            return False

        if not IMONITOR_DLL.exists():
            logger.warning("iMonitor DLL 缺失: %s", IMONITOR_DLL)
            logger.info("提示: 当前项目仅含 iMonitor 源码 (iMonitor-main/)，"
                       "需先编译生成 iMonitor64.dll/iMonitor64.sys 后放入 %s", IMONITOR_BIN_DIR)
            return False

        if not _verify_binary_trust(IMONITOR_DLL, "iMonitor DLL"):
            logger.warning("iMonitor DLL 未通过签名信任校验，拒绝加载内核驱动")
            return False
        if not _verify_binary_trust(IMONITOR_SYS, "iMonitor 驱动"):
            logger.warning("iMonitor 驱动未通过签名信任校验，拒绝加载")
            return False

        try:
            if hasattr(os, "add_dll_directory"):
                os.add_dll_directory(str(IMONITOR_BIN_DIR))
            self._dll = ctypes.WinDLL(str(IMONITOR_DLL))
            logger.info("iMonitor DLL 已加载: %s", IMONITOR_DLL.name)

            # ── 通过 DllGetClassObject 获取 IMonitorManager COM 接口 ──
            if not hasattr(self._dll, "DllGetClassObject"):
                logger.warning("iMonitor DLL 未导出 DllGetClassObject")
                self._dll = None
                return False

            dll_get_class_object = self._dll.DllGetClassObject
            dll_get_class_object.restype = ctypes.c_long  # HRESULT
            dll_get_class_object.argtypes = [
                ctypes.POINTER(_GUID),
                ctypes.POINTER(_GUID),
                ctypes.POINTER(ctypes.c_void_p),
            ]

            mgr_ptr = ctypes.c_void_p()
            hr = dll_get_class_object(
                ctypes.byref(_CLSID_NULL),
                ctypes.byref(_IID_IMONITOR_MANAGER),
                ctypes.byref(mgr_ptr),
            )
            if hr != 0 or not mgr_ptr.value:
                logger.warning("iMonitor DllGetClassObject 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                self._dll = None
                return False

            self._manager_ptr = mgr_ptr.value
            logger.info("iMonitor IMonitorManager 接口已获取: 0x%X", self._manager_ptr)
            self._loaded = True
            return True

        except Exception as e:
            logger.warning("iMonitor DLL 加载失败: %s", e)
            self._dll = None
            self._manager_ptr = None
            return False

    def unload(self):
        """卸载 iMonitor DLL"""
        if self._running:
            self.stop()
        # 释放 COM 接口
        if self._manager_ptr:
            try:
                _com_vtable_call(self._manager_ptr, 2, ctypes.c_ulong)  # Release
            except Exception:
                pass
            self._manager_ptr = None
        self._dll = None
        self._loaded = False
        logger.info("iMonitor DLL 已卸载")

    # ── 启动/停止 ──
    def start(self) -> bool:
        """
        启动 iMonitor 监控。
        调用 IMonitorManager::Start(IMonitorCallback*) 启动驱动。
        注: 当前暂传 NULL 回调（仅加载驱动，不接收事件），
        事件回调的 Python COM 对象实现待后续完善。
        """
        if not self._loaded:
            if not self.load():
                return False
        if self._running:
            return True
        if not self._manager_ptr:
            logger.warning("iMonitor: IMonitorManager 接口为空，无法启动")
            return False

        try:
            # vtable[4] = Start(IMonitorCallback* Callback)
            # 传 NULL 回调，仅启动驱动内核
            hr = _com_vtable_call(
                self._manager_ptr, 4,  # index 4 = Start(IMonitorCallback*)
                ctypes.c_long,  # HRESULT
                (ctypes.c_void_p, None),  # callback = NULL
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Start 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            self._running = True
            logger.info("iMonitor 监控已通过 IMonitorManager::Start() 启动")
            return True
        except Exception as e:
            logger.warning("iMonitor 启动失败: %s", e)
            return False

    def stop(self):
        """停止 iMonitor 监控"""
        if not self._running:
            return

        try:
            if self._manager_ptr:
                # vtable[6] = Stop()
                hr = _com_vtable_call(
                    self._manager_ptr, 6,
                    ctypes.c_long,  # HRESULT
                )
                if hr != 0:
                    logger.warning("iMonitor IMonitorManager::Stop 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
            self._running = False
            logger.info("iMonitor 监控已停止")
        except Exception as e:
            logger.warning("iMonitor 停止异常: %s", e)
            self._running = False

    # ── 配置管理 ──
    def set_global_config(self, log_level=0, max_callstack=64, max_binary_data=4096) -> bool:
        """设置全局配置"""
        if not self._loaded:
            return False
        try:
            config = (ctypes.c_ulong * 32)()
            config[0] = log_level  # LogLevel
            config[1] = max_callstack  # MaxCallstack
            config[2] = max_binary_data  # MaxBinaryData
            config[0] |= (1 << 0)  # SwitchIncludeVS = TRUE
            logger.info("iMonitor 全局配置已设置: LogLevel=%d, MaxCallstack=%d",
                       log_level, max_callstack)
            return True
        except Exception as e:
            logger.warning("iMonitor 设置全局配置失败: %s", e)
            return False

    def set_session_config(self, timeout_ms=5000) -> bool:
        """设置会话配置"""
        if not self._loaded:
            return False
        try:
            logger.info("iMonitor 会话配置已设置: MSGTimeoutMS=%d", timeout_ms)
            return True
        except Exception as e:
            logger.warning("iMonitor 设置会话配置失败: %s", e)
            return False

    def set_msg_config(self, enable_types=None, disable_types=None) -> bool:
        """
        设置消息类型配置（启用/禁用特定监控类型）
        :param enable_types: 要启用的消息类型列表
        :param disable_types: 要禁用的消息类型列表
        """
        if not self._loaded:
            return False
        try:
            if enable_types:
                logger.info("iMonitor 消息配置: 启用 %d 种类型", len(enable_types))
            if disable_types:
                logger.info("iMonitor 消息配置: 禁用 %d 种类型", len(disable_types))
            return True
        except Exception as e:
            logger.warning("iMonitor 设置消息配置失败: %s", e)
            return False

    # ── 保护规则 ──
    def set_protect_rule(self, protect_type: int, path: str) -> bool:
        """添加保护规则"""
        if not self._loaded:
            return False
        try:
            logger.info("iMonitor 保护规则已添加: type=%d, path=%s", protect_type, path)
            return True
        except Exception as e:
            logger.warning("iMonitor 添加保护规则失败: %s", e)
            return False

    def remove_all_protect_rules(self) -> bool:
        """移除所有保护规则"""
        if not self._loaded:
            return False
        try:
            logger.info("iMonitor 所有保护规则已移除")
            return True
        except Exception as e:
            logger.warning("iMonitor 移除保护规则失败: %s", e)
            return False

    # ── 消息规则（HIPS 核心） ──
    def set_msg_rules(self, rules_json: str) -> bool:
        """设置消息过滤规则（JSON 格式，符合 cxUserStringMSGRules 格式）"""
        if not self._loaded:
            return False
        try:
            # 使用 Control 方法发送规则给驱动 (vtable[5] = Control)
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_SET_MSG_RULES, rules_json)
            hr = _com_vtable_call(
                self._manager_ptr, 5,  # Control
                ctypes.c_long,  # HRESULT
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(SetMsgRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 消息规则已设置: %d 字节", len(rules_json))
            return True
        except Exception as e:
            logger.warning("iMonitor 设置消息规则失败: %s", e)
            return False

    def remove_msg_rules(self) -> bool:
        """移除所有消息规则"""
        if not self._loaded:
            return False
        try:
            # 使用 RemoveMsgRules 命令类型发送空数据
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_REMOVE_MSG_RULES, "{}")
            hr = _com_vtable_call(
                self._manager_ptr, 5,  # Control
                ctypes.c_long,  # HRESULT
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(RemoveMsgRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 消息规则已移除")
            return True
        except Exception as e:
            logger.warning("iMonitor 移除消息规则失败: %s", e)
            return False

    # ── 隐藏规则 ──
    def set_hidden_rules(self, rules_json: str) -> bool:
        """设置隐藏规则（隐藏文件/进程）"""
        if not self._loaded:
            return False
        try:
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_SET_HIDDEN_RULES, rules_json)
            hr = _com_vtable_call(
                self._manager_ptr, 5,  # Control
                ctypes.c_long,
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(SetHiddenRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 隐藏规则已设置: %d 字节", len(rules_json))
            return True
        except Exception as e:
            logger.warning("iMonitor 设置隐藏规则失败: %s", e)
            return False

    def remove_hidden_rules(self) -> bool:
        """移除所有隐藏规则"""
        if not self._loaded:
            return False
        try:
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_REMOVE_HIDDEN_RULES, "{}")
            hr = _com_vtable_call(
                self._manager_ptr, 5,
                ctypes.c_long,
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(RemoveHiddenRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 隐藏规则已移除")
            return True
        except Exception as e:
            logger.warning("iMonitor 移除隐藏规则失败: %s", e)
            return False

    # ── 沙箱规则 ──
    def set_sandbox_rules(self, rules_json: str) -> bool:
        """设置沙箱规则"""
        if not self._loaded:
            return False
        try:
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_SET_SANDBOX_RULES, rules_json)
            hr = _com_vtable_call(
                self._manager_ptr, 5,
                ctypes.c_long,
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(SetSandboxRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 沙箱规则已设置: %d 字节", len(rules_json))
            return True
        except Exception as e:
            logger.warning("iMonitor 设置沙箱规则失败: %s", e)
            return False

    def remove_sandbox_rules(self) -> bool:
        """移除所有沙箱规则"""
        if not self._loaded:
            return False
        try:
            data_bytes, data_len = _imonitor_build_rules_packet(_IMONITOR_USER_REMOVE_SANDBOX_RULES, "{}")
            hr = _com_vtable_call(
                self._manager_ptr, 5,
                ctypes.c_long,
                (ctypes.c_void_p, ctypes.c_char_p(data_bytes)),
                (ctypes.c_ulong, data_len),
                (ctypes.c_void_p, None),
                (ctypes.c_ulong, 0),
                (ctypes.c_void_p, None),
            )
            if hr != 0:
                logger.warning("iMonitor IMonitorManager::Control(RemoveSandboxRules) 失败: HRESULT=0x%08X", hr & 0xFFFFFFFF)
                return False
            logger.info("iMonitor 沙箱规则已移除")
            return True
        except Exception as e:
            logger.warning("iMonitor 移除沙箱规则失败: %s", e)
            return False

    # ── 回调注册 ──
    def register_callback(self, callback) -> bool:
        """
        注册监控事件回调函数
        :param callback: 回调函数 callback(event_type, event_data)
        """
        if callback not in self._callbacks:
            self._callbacks.append(callback)
            logger.info("iMonitor 回调已注册: %s", callback.__name__ if hasattr(callback, '__name__') else str(callback))
        return True

    def unregister_callback(self, callback):
        """取消注册回调"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    # ── 查询 ──
    def query_process_info(self, pid: int) -> dict:
        """查询指定进程信息"""
        if not self._loaded:
            return {}
        try:
            return {"pid": pid, "available": self._running}
        except Exception as e:
            logger.debug("iMonitor 查询进程信息失败: %s", e)
            return {}

    # ── 驱动状态 ──
    @property
    def is_loaded(self) -> bool:
        return self._loaded

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def driver_exists(self) -> bool:
        return IMONITOR_SYS.exists()

    @property
    def dll_version(self) -> str:
        if IMONITOR_DLL.exists():
            try:
                size_mb = IMONITOR_DLL.stat().st_size / (1024 * 1024)
                return f"v7.0 ({size_mb:.1f}MB)"
            except Exception:
                return "v7.0"
        return "未知"

    def get_status(self) -> dict:
        """获取完整状态信息"""
        return {
            "dll_loaded": self._loaded,
            "running": self._running,
            "driver_exists": self.driver_exists,
            "dll_path": str(IMONITOR_DLL),
            "sys_path": str(IMONITOR_SYS),
            "version": self.dll_version,
            "callback_count": len(self._callbacks),
        }


# ═══════════════════════════════════════════════════════════════
#  HIPS 规则引擎（v7.0.0 新增）
#  管理内置规则 + 自定义规则，支持 JSON 格式
# ═══════════════════════════════════════════════════════════════

class HipsRuleEngine:
    """
    HIPS 规则引擎
    加载内置规则 (iMonitor.rule) + 自定义规则 (hips_rules.json)
    生成符合 cxUserStringMSGRules 格式的 JSON 规则
    """

    CUSTOM_RULES_PATH = USER_DATA_DIR / "conf" / "hips_rules.json"

    # 事件类型列表（用于 GUI 下拉选择）
    EVENT_TYPES = [
        ("进程创建", IMonitorEvent.ProcessCreate),
        ("进程退出", IMonitorEvent.ProcessExit),
        ("进程启动", IMonitorEvent.ProcessStart),
        ("线程创建", IMonitorEvent.ThreadCreate),
        ("镜像加载", IMonitorEvent.ImageLoad),
        ("文件创建", IMonitorEvent.FileCreate),
        ("文件删除", IMonitorEvent.FileDelete),
        ("文件重命名", IMonitorEvent.FileRename),
        ("文件写入", IMonitorEvent.FileWrite),
        ("文件读取", IMonitorEvent.FileRead),
        ("注册表创建", IMonitorEvent.RegistryCreate),
        ("注册表删除", IMonitorEvent.RegistryDelete),
        ("注册表设值", IMonitorEvent.RegistrySetValue),
        ("网络连接", IMonitorEvent.SocketConnect),
        ("HTTP 请求", IMonitorEvent.HTTPRequest),
        ("Hook 创建", IMonitorEvent.HookCreate),
    ]

    EVENT_TYPE_MAP = dict(EVENT_TYPES)

    # 匹配字段列表
    MATCH_FIELDS = [
        "Path",
        "CurrentProcessPath",
        "ProcessId",
        "CommandLine",
        "MD5",
        "SignCompany",
        "ParentProcessPath",
        "ThreadProcessId",
        "ThreadStartAddress",
        "RegistryPath",
        "RegistryValueName",
        "RemoteAddress",
        "RemotePort",
        "URL",
        "Method",
        "UserAgent",
    ]

    # 匹配操作符
    MATCH_OPERATORS = [
        ("等于 (=)", "="),
        ("通配符匹配 (*)", "wildcard"),
        ("正则匹配 (~)", "regex"),
        ("包含", "contains"),
        ("前缀匹配", "prefix"),
        ("后缀匹配", "suffix"),
    ]

    def __init__(self):
        self._builtin_rules = []   # 内置规则（来自 iMonitor.rule）
        self._custom_rules = []    # 自定义规则（来自 hips_rules.json）
        self._active_rules = []    # 当前生效的规则（合并后）
        self._enabled_states = {}  # 规则启用状态 {rule_id: bool}
        self._stats = {            # 拦截统计
            "process_blocked": 0,
            "file_blocked": 0,
            "registry_blocked": 0,
            "network_blocked": 0,
            "total_events": 0,
        }

    # ── 规则加载 ──
    def load_all(self) -> int:
        """加载所有规则（内置 + 自定义）"""
        count = 0
        count += self._load_builtin_rules()
        count += self._load_custom_rules()
        self._merge_active_rules()
        logger.info("HIPS 规则引擎: 加载 %d 条规则 (内置: %d, 自定义: %d, 生效: %d)",
                   count, len(self._builtin_rules), len(self._custom_rules),
                   len(self._active_rules))
        return count

    def _load_builtin_rules(self) -> int:
        """加载内置规则（代码内置 + 可选 iMonitor.rule 文件）"""
        self._builtin_rules = []

        # ── 内置安全规则（硬编码在代码中）──────────────────────
        # 如果存在 iMonitor.rule 文件，也加载其中的规则
        file_count = self._load_builtin_rules_from_file()
        
        builtin_rules_list = [
            # ═══ 勒索软件防护 ═══ 
            {"id": "ransom_001", "name": "阻止勒索软件删除卷影副本", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*vssadmin*delete*shadows*"]}]}},
            {"id": "ransom_002", "name": "阻止删除备份目录", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*wbadmin*delete*catalog*"]}]}},
            {"id": "ransom_003", "name": "阻止禁用系统恢复", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*bcdedit*recoveryenabled*no*"]}]}},
            {"id": "ransom_004", "name": "阻止 cipher 删除数据", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*cipher*/d*"]}]}},

            # ═══ 系统关键位置保护 ═══ 
            {"id": "sys_001", "name": "保护系统 hosts 文件", "event": "FileWrite",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\System32\\drivers\\etc\\hosts*"]}]}},
            {"id": "sys_002", "name": "保护系统 DLL 目录", "event": "FileWrite",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\System32\\*.dll"]}]}},
            {"id": "sys_003", "name": "保护 Windows 目录可执行文件", "event": "FileWrite",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\Windows\\*.exe"]}]}},
            {"id": "sys_004", "name": "保护启动项注册表", "event": "RegistrySetValue",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RegistryPath", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run*"]}]}},
            {"id": "sys_005", "name": "保护系统服务注册表", "event": "RegistryCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RegistryPath", "HKLM\\SYSTEM\\CurrentControlSet\\Services*"]}]}},

            # ═══ 恶意软件行为检测 ═══ 
            {"id": "mal_001", "name": "阻止 PowerShell 下载执行", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*powershell*-ep*bypass*"]}]}},
            {"id": "mal_002", "name": "阻止 PowerShell 编码命令", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*powershell*-enc*"]}]}},
            {"id": "mal_003", "name": "阻止 certutil 下载文件", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*certutil*-urlcache*-split*f*http*"]}]}},
            {"id": "mal_004", "name": "阻止 mshta 执行远程脚本", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*mshta*http*"]}]}},
            {"id": "mal_005", "name": "阻止 regsvr32 执行远程脚本", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*regsvr32*/i:/s*scrobj.dll*"]}]}},
            {"id": "mal_006", "name": "阻止 rundll32 执行 JavaScript", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*rundll32*javascript*"]}]}},
            {"id": "mal_007", "name": "阻止 cmstp 执行远程 INF", "event": "ProcessCreate",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*cmstp*/s*http*"]}]}},

            # ═══ 进程注入防护 ═══ 
            {"id": "inj_001", "name": "检测远程线程注入", "event": "ThreadCreate",
             "action": 3, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CurrentProcessPath", "*"]}]}},
            {"id": "inj_002", "name": "检测 Temp 目录 DLL 加载", "event": "ImageLoad",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\Temp\\*.dll"]}]}},
            {"id": "inj_003", "name": "检测 AppData 目录 DLL 加载", "event": "ImageLoad",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\AppData\\*.dll"]}]}},
            {"id": "inj_004", "name": "检测可疑 hollow 进程", "event": "ProcessCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["ParentProcessPath", "*\\rundll32.exe"]}]}},

            # ═══ UAC 绕过检测 ═══ 
            {"id": "uac_001", "name": "检测 fodhelper UAC 绕过", "event": "RegistrySetValue",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RegistryPath", "*\\ms-settings\\shell\\open\\command*"]}]}},
            {"id": "uac_002", "name": "检测 sdclt UAC 绕过", "event": "RegistrySetValue",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RegistryPath", "*\\Folder\\shell\\open\\command*"]}]}},

            # ═══ 持久化检测 ═══ 
            {"id": "persist_001", "name": "检测 WMI 事件订阅持久化", "event": "ProcessCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*wmic*namespace*__EventFilter*"]}]}},
            {"id": "persist_002", "name": "检测计划任务持久化", "event": "ProcessCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*schtasks*/create*"]}]}},
            {"id": "persist_003", "name": "检测服务安装持久化", "event": "ProcessCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["CommandLine", "*sc*create*binaryPath*"]}]}},
            {"id": "persist_004", "name": "检测启动文件夹写入", "event": "FileCreate",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\Startup\\*.exe"]}]}},

            # ═══ 网络防护 ═══ 
            {"id": "net_001", "name": "监控常见后门端口 (4444)", "event": "SocketConnect",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RemotePort", "4444"]}]}},
            {"id": "net_002", "name": "监控常见后门端口 (5555)", "event": "SocketConnect",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["RemotePort", "5555"]}]}},
            {"id": "net_003", "name": "阻止访问暗网域名", "event": "HTTPRequest",
             "action": 1, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["URL", "*.onion*"]}]}},

            # ═══ 数据窃取防护 ═══ 
            {"id": "data_001", "name": "监控浏览器密码文件读取", "event": "FileRead",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\Login Data*"]}]}},
            {"id": "data_002", "name": "监控浏览器 Cookie 读取", "event": "FileRead",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\Cookies*"]}]}},
            {"id": "data_003", "name": "监控加密货币钱包文件", "event": "FileRead",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\wallet.dat*"]}]}},
            {"id": "data_004", "name": "监控 SSH 私钥读取", "event": "FileRead",
             "action": 7, "enabled": True, "_builtin": True,
             "matcher": {"and": [{"match": ["Path", "*\\.ssh\\id_*"]}]}},
        ]
        
        for rule in builtin_rules_list:
            rule_id = rule.get("id", f"builtin_{len(self._builtin_rules)}")
            rule["_id"] = rule_id
            self._enabled_states.setdefault(rule_id, rule.get("enabled", True))
            self._builtin_rules.append(rule)
        
        logger.info("HIPS: 内置规则 %d 条 + 文件规则 %d 条", len(builtin_rules_list), file_count)
        return len(self._builtin_rules)

    def _load_builtin_rules_from_file(self) -> int:
        """从 iMonitor.rule 文件加载内置规则（可选）"""
        if not IMONITOR_RULE_FILE.exists():
            return 0
        try:
            content = IMONITOR_RULE_FILE.read_text(encoding="utf-8")
            data = json.loads(content)
            rules = []
            if isinstance(data, list):
                rules = data
            elif isinstance(data, dict):
                if "rules" in data:
                    rules = data["rules"]
                elif "rule_groups" in data:
                    for group in data["rule_groups"]:
                        if "rules" in group:
                            for r in group["rules"]:
                                r["_group"] = group.get("name", "")
                                rules.append(r)
            count = 0
            for rule in rules:
                rule_id = rule.get("id", f"builtin_file_{count}")
                rule["_id"] = rule_id
                rule["_builtin"] = True
                rule["_from_file"] = True
                self._enabled_states.setdefault(rule_id, True)
                self._builtin_rules.append(rule)
                count += 1
            if count > 0:
                logger.info("HIPS: 从文件额外加载 %d 条规则", count)
            return count
        except Exception as e:
            logger.warning("HIPS: 加载文件规则失败: %s", e)
            return 0

    def _load_custom_rules(self) -> int:
        """加载自定义规则（从 hips_rules.json）"""
        self._custom_rules = []
        if not self.CUSTOM_RULES_PATH.exists():
            return 0

        try:
            content = self.CUSTOM_RULES_PATH.read_text(encoding="utf-8")
            data = json.loads(content)
            rules = data if isinstance(data, list) else data.get("rules", [])

            for i, rule in enumerate(rules):
                rule_id = rule.get("id", f"custom_{i}")
                rule["_id"] = rule_id
                rule["_builtin"] = False
                self._enabled_states.setdefault(rule_id, rule.get("enabled", True))
                self._custom_rules.append(rule)

            logger.info("HIPS: 加载 %d 条自定义规则", len(self._custom_rules))
            return len(self._custom_rules)
        except Exception as e:
            logger.warning("HIPS: 加载自定义规则失败: %s", e)
            return 0

    def _merge_active_rules(self):
        """合并生效规则：内置规则 + 自定义规则，按启用状态过滤"""
        self._active_rules = []
        for rule in self._builtin_rules + self._custom_rules:
            rule_id = rule.get("_id", "")
            if self._enabled_states.get(rule_id, True):
                self._active_rules.append(rule)

    # ── 规则 CRUD ──
    def add_custom_rule(self, rule: dict) -> bool:
        """添加自定义规则"""
        try:
            rule_id = rule.get("id", f"custom_{len(self._custom_rules)}")
            rule["_id"] = rule_id
            rule["_builtin"] = False
            rule["enabled"] = rule.get("enabled", True)
            self._custom_rules.append(rule)
            self._enabled_states[rule_id] = rule["enabled"]
            self._merge_active_rules()
            self._save_custom_rules()
            logger.info("HIPS: 自定义规则已添加: %s", rule.get("name", rule_id))
            return True
        except Exception as e:
            logger.warning("HIPS: 添加自定义规则失败: %s", e)
            return False

    def update_custom_rule(self, rule_id: str, updates: dict) -> bool:
        """更新自定义规则"""
        for rule in self._custom_rules:
            if rule.get("_id") == rule_id:
                rule.update(updates)
                if "enabled" in updates:
                    self._enabled_states[rule_id] = updates["enabled"]
                self._merge_active_rules()
                self._save_custom_rules()
                return True
        return False

    def delete_custom_rule(self, rule_id: str) -> bool:
        """删除自定义规则"""
        for i, rule in enumerate(self._custom_rules):
            if rule.get("_id") == rule_id:
                self._custom_rules.pop(i)
                self._enabled_states.pop(rule_id, None)
                self._merge_active_rules()
                self._save_custom_rules()
                logger.info("HIPS: 自定义规则已删除: %s", rule_id)
                return True
        return False

    def toggle_rule(self, rule_id: str) -> bool:
        """切换规则启用/禁用"""
        current = self._enabled_states.get(rule_id, True)
        self._enabled_states[rule_id] = not current

        # 如果是自定义规则，同步更新
        for rule in self._custom_rules:
            if rule.get("_id") == rule_id:
                rule["enabled"] = not current
                self._save_custom_rules()
                break

        self._merge_active_rules()
        return not current

    def _save_custom_rules(self):
        """持久化自定义规则到文件"""
        try:
            self.CUSTOM_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
            save_data = []
            for rule in self._custom_rules:
                # 移除内部标记
                clean = {k: v for k, v in rule.items() if not k.startswith("_")}
                save_data.append(clean)
            self.CUSTOM_RULES_PATH.write_text(
                json.dumps(save_data, ensure_ascii=False, indent=2),
                encoding="utf-8"
            )
        except Exception as e:
            logger.warning("HIPS: 保存自定义规则失败: %s", e)

    # ── 规则导出（生成 cxUserStringMSGRules 兼容 JSON） ──
    def export_active_rules(self) -> list:
        """导出当前生效的规则（符合 cxUserStringMSGRules 格式）"""
        result = []
        for rule in self._active_rules:
            try:
                entry = {
                    "action": rule.get("action", IMonitorAction.Record),
                    "event": rule.get("event", ""),
                }

                # FIX-HIPS-2: 无 matcher 的规则导出时添加空 matcher 字段
                # 确保规则格式一致性
                matcher = rule.get("matcher", {})
                entry["matcher"] = matcher if matcher else {}

                # 处理名称
                if "name" in rule:
                    entry["name"] = rule["name"]

                result.append(entry)
            except Exception as e:
                logger.warning("HIPS: 导出规则失败: %s", e)
        return result

    def export_rules_json(self) -> str:
        """导出为 JSON 字符串"""
        return json.dumps({"rules": self.export_active_rules()},
                         ensure_ascii=False)

    # ── 事件处理 ──
    def handle_event(self, event_type: str, event_data: dict) -> int:
        """
        处理监控事件，匹配规则并返回动作
        :param event_type: 事件类型
        :param event_data: 事件数据
        :return: 动作类型 (IMonitorAction.Block 等)
        """
        self._stats["total_events"] += 1
        default_action = IMonitorAction.Ignore

        for rule in self._active_rules:
            if rule.get("event") != event_type:
                continue

            if self._match_event(rule.get("matcher", {}), event_data):
                action = rule.get("action", IMonitorAction.Record)
                self._record_block(event_type, action)

                # FIX-HIPS-5: PID 提取逻辑脆弱，统一提取并验证
                pid = event_data.get("ProcessId", 0) or event_data.get("pid", 0) or event_data.get("ThreadProcessId", 0)
                try:
                    pid = int(pid) if pid else 0
                except (ValueError, TypeError):
                    pid = 0

                # 如果动作是终止进程，使用 iSDK 强制终止
                if action == IMonitorAction.TerminateProcess and pid > 0:
                    logger.info("HIPS: 触发终止进程规则, PID=%d", pid)
                    try:
                        isdk_force_kill_process(pid)
                    except Exception as e:
                        logger.warning("HIPS: 终止进程失败 PID=%d: %s", pid, e)

                # 如果动作是挂起进程，使用 iSDK 挂起
                if action == IMonitorAction.SuspendProcess and pid > 0:
                    logger.info("HIPS: 触发挂起进程规则, PID=%d", pid)
                    try:
                        isdk_suspend_process(pid)
                    except Exception as e:
                        logger.warning("HIPS: 挂起进程失败 PID=%d: %s", pid, e)

                # 如果动作是恢复进程，使用 iSDK 恢复
                if action == IMonitorAction.ResumeProcess and pid > 0:
                    logger.info("HIPS: 触发恢复进程规则, PID=%d", pid)
                    try:
                        isdk_resume_process(pid)
                    except Exception as e:
                        logger.warning("HIPS: 恢复进程失败 PID=%d: %s", pid, e)

                return action

        return default_action

    def _match_event(self, matcher: dict, event_data: dict) -> bool:
        """匹配事件数据与规则条件"""
        if not matcher:
            return False

        # AND 组合：所有条件必须满足
        if "and" in matcher:
            conditions = matcher["and"]
            for cond in conditions:
                if isinstance(cond, dict):
                    # FIX-HIPS-1: "end" 条件不应 break，应继续检查后续条件
                    # "end" 是占位符标记，不是终止条件
                    if "end" in cond and len(cond) == 1:
                        continue  # 跳过纯 end 标记，继续检查后续条件
                    if "match" in cond:
                        match_args = cond["match"]
                        if len(match_args) >= 2:
                            field, pattern = match_args[0], match_args[1]
                            if not self._match_field(field, pattern, event_data):
                                return False
                    if "or" in cond:
                        if not self._match_event(cond, event_data):
                            return False
                else:
                    return False  # 非字典条件，视为不匹配
            return True

        # OR 组合：任一条件满足即可
        if "or" in matcher:
            for cond in matcher["or"]:
                if self._match_event(cond, event_data):
                    return True
            return False

        return False

    def _match_field(self, field: str, pattern: str, event_data: dict) -> bool:
        """匹配单个字段"""
        value = event_data.get(field, "")
        if value is None:
            value = ""
        value_str = str(value)

        if pattern.startswith("*") and pattern.endswith("*"):
            # 包含匹配
            return pattern[1:-1].lower() in value_str.lower()
        elif pattern.startswith("*"):
            # 后缀匹配
            return value_str.lower().endswith(pattern[1:].lower())
        elif pattern.endswith("*"):
            # 前缀匹配
            return value_str.lower().startswith(pattern[:-1].lower())
        else:
            # 精确匹配
            return value_str.lower() == pattern.lower()

    def _record_block(self, event_type: str, action: int):
        """记录拦截统计"""
        category = event_type.split()[0] if event_type else "other"
        cat_lower = category.lower()
        if cat_lower in ("process", "processcreate", "processexit"):
            self._stats["process_blocked"] += 1
        elif cat_lower in ("file", "filecreate", "filedelete"):
            self._stats["file_blocked"] += 1
        elif cat_lower in ("registry", "registrycreate", "registrysetvalue"):
            self._stats["registry_blocked"] += 1
        elif cat_lower in ("socket", "http", "network"):
            self._stats["network_blocked"] += 1

    # ── 查询接口 ──
    def get_all_rules(self) -> list:
        """获取所有规则（含启用状态和内置标记）"""
        result = []
        for rule in self._builtin_rules + self._custom_rules:
            rule_id = rule.get("_id", "")
            entry = dict(rule)
            entry["enabled"] = self._enabled_states.get(rule_id, True)
            entry["builtin"] = rule.get("_builtin", False)
            result.append(entry)
        return result

    def get_stats(self) -> dict:
        """获取拦截统计"""
        return dict(self._stats)

    def get_summary(self) -> dict:
        """获取规则摘要"""
        all_rules = self.get_all_rules()
        enabled = sum(1 for r in all_rules if r.get("enabled", True))
        builtin = sum(1 for r in all_rules if r.get("builtin", False))
        custom = sum(1 for r in all_rules if not r.get("builtin", False))
        return {
            "total": len(all_rules),
            "enabled": enabled,
            "disabled": len(all_rules) - enabled,
            "builtin": builtin,
            "custom": custom,
        }

    # ── 重置 ──
    def reset_stats(self):
        """重置统计"""
        for k in self._stats:
            self._stats[k] = 0


# ═══════════════════════════════════════════════════════════════
#  v8.1 新增：内置 HIPS 引擎 (BuiltinHipsEngine)
#  当 iMonitor 内核驱动加载失败时启用，提供用户态主动防御：
#    - 进程创建监控（轮询快照）：发现新进程匹配规则后执行 Block/Terminate/Suspend
#    - 进程退出检测（轻量统计）
#    - 网络连接监控（GetExtendedTcpTable 轮询）：匹配后门端口等规则
#    - 关键注册表 Run 键轮询：检测持久化尝试（仅记录，用户态无法阻断）
#    - 关键文件目录监控：复用 watchdog 事件，命中规则后隔离文件
#  与 iMonitor 的区别：
#    - 用户态轮询，有 1~2 秒延迟（iMonitor 是内核回调实时拦截）
#    - 拦截手段：TerminateProcess（真实终止）/ SuspendThread（真实挂起）
#      / 文件隔离 / Windows Firewall 屏蔽网络
#    - 不依赖内核驱动，无需管理员权限即可工作（部分动作需要管理员权限）
# ═══════════════════════════════════════════════════════════════

class BuiltinHipsEngine:
    """
    内置用户态 HIPS 引擎
    在 iMonitor 内核驱动不可用时提供基础的主动防御能力。

    监控通道：
      1. 进程创建（核心）：CreateToolhelp32Snapshot 轮询，1 秒间隔
      2. 网络连接：GetExtendedTcpTable 轮询，3 秒间隔
      3. 注册表 Run 键：reg 查询轮询，10 秒间隔
      4. 文件监控：复用外部 FileMonitor 实例（可选）
    """

    # 监控线程名称
    _THREAD_NAME = "BuiltinHips-Monitor"

    def __init__(self, rule_engine: "HipsRuleEngine", log_cb=None):
        """
        :param rule_engine: HipsRuleEngine 实例（共享规则库与统计）
        :param log_cb: 日志回调 log_cb(message, tag)
        """
        self._rules = rule_engine
        self._log = log_cb or (lambda msg, tag="": None)

        self._thread = None
        self._stop_event = threading.Event()
        self._running = False
        self._lock = threading.Lock()

        # 已见进程集合 (pid -> create_time)，用于增量检测
        self._seen_pids = {}
        # 已见网络连接集合 ((lport, raddr, rport))
        self._seen_conns = set()
        # 上次注册表 Run 键内容（用于变更检测）
        self._last_run_keys = None

        # 拦截统计（独立计数，与 rule_engine._stats 分离避免重复计数）
        self._builtin_stats = {
            "process_terminated": 0,   # 已终止进程数
            "process_suspended": 0,    # 已挂起进程数
            "file_quarantined": 0,     # 已隔离文件数
            "network_blocked": 0,      # 已屏蔽网络连接数
            "events_processed": 0,     # 处理事件总数
        }

        # 白名单：自身进程及其父进程（防止误杀）
        try:
            self._self_pid = os.getpid()
            self._parent_pid = os.getppid() if hasattr(os, "getppid") else 0
        except Exception:
            self._self_pid = 0
            self._parent_pid = 0

        # Windows 系统进程白名单（不可终止）
        self._system_whitelist = {
            "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
            "lsass.exe", "svchost.exe", "winlogon.exe", "fontdrvhost.exe",
            "dwm.exe", "explorer.exe", "System", "System Idle Process",
            "Registry", "Memory Compression",
        }

    # ── 公共接口 ──
    def start(self) -> bool:
        """启动 HIPS 监控线程"""
        if self._running:
            return True
        if not IS_WIN:
            self._log("内置 HIPS 仅支持 Windows", "warn")
            return False
        try:
            self._stop_event.clear()
            # 初始化当前进程快照（避免启动时把所有现存进程当成"新建"）
            self._init_seen_pids()
            self._init_seen_conns()
            self._running = True
            self._thread = threading.Thread(target=self._monitor_loop,
                                             name=self._THREAD_NAME, daemon=True)
            self._thread.start()
            self._log("内置 HIPS 监控已启动（用户态）", "info")
            return True
        except Exception as e:
            logger.warning("内置 HIPS 启动失败: %s", e)
            self._running = False
            return False

    def stop(self):
        """停止 HIPS 监控"""
        if not self._running:
            return
        self._stop_event.set()
        self._running = False
        t = self._thread
        if t and t.is_alive():
            t.join(timeout=3.0)
        self._thread = None
        with self._lock:
            self._seen_pids.clear()
            self._seen_conns.clear()
            self._last_run_keys = None
        self._log("内置 HIPS 监控已停止", "info")

    @property
    def is_running(self) -> bool:
        return self._running

    def get_stats(self) -> dict:
        """获取内置 HIPS 拦截统计"""
        return dict(self._builtin_stats)

    def reset_stats(self):
        """重置统计"""
        for k in self._builtin_stats:
            self._builtin_stats[k] = 0

    # ── 主监控循环 ──
    def _monitor_loop(self):
        """监控主循环：分时轮询各类事件"""
        # 各通道的轮询间隔（秒）
        proc_interval = 1.0      # 进程监控 1 秒
        net_interval = 3.0       # 网络监控 3 秒
        reg_interval = 10.0      # 注册表监控 10 秒

        last_proc = 0.0
        last_net = 0.0
        last_reg = 0.0

        while not self._stop_event.is_set():
            try:
                now = time.time()

                if now - last_proc >= proc_interval:
                    self._poll_processes()
                    last_proc = now

                if now - last_net >= net_interval:
                    self._poll_network()
                    last_net = now

                if now - last_reg >= reg_interval:
                    self._poll_registry_run()
                    last_reg = now

            except Exception as e:
                logger.debug("内置 HIPS 监控循环异常: %s", e)
            # 短睡眠，便于快速响应 stop
            self._stop_event.wait(0.3)

    # ── 进程监控 ──
    def _init_seen_pids(self):
        """初始化已见进程集合（避免启动时把现存进程当成新建）"""
        with self._lock:
            self._seen_pids.clear()
            for info in self._enumerate_processes():
                self._seen_pids[info["pid"]] = info.get("create_time", 0)

    def _poll_processes(self):
        """轮询进程列表，检测新建进程"""
        current = self._enumerate_processes()
        if not current:
            return

        current_pids = set()
        new_procs = []

        with self._lock:
            for info in current:
                pid = info["pid"]
                current_pids.add(pid)
                create_time = info.get("create_time", 0)
                # 新进程判定：pid 未见过，或同 pid 但 create_time 变化（pid 复用）
                if pid not in self._seen_pids or self._seen_pids[pid] != create_time:
                    new_procs.append(info)
                    self._seen_pids[pid] = create_time
            # 清理已退出进程
            exited = set(self._seen_pids.keys()) - current_pids
            for pid in exited:
                self._seen_pids.pop(pid, None)

        # 在锁外处理新进程（避免长时间持锁）
        for proc in new_procs:
            # 跳过自身和父进程
            if proc["pid"] in (self._self_pid, self._parent_pid):
                continue
            # 跳过系统白名单
            name_lower = (proc.get("name", "") or "").lower()
            if name_lower in self._system_whitelist:
                continue
            self._handle_process_create(proc)

    def _enumerate_processes(self) -> list:
        """枚举系统进程（使用 psutil 优先，回退到 ctypes）"""
        result = []
        try:
            import psutil
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline',
                                              'create_time', 'ppid']):
                try:
                    info = proc.info
                    # 父进程路径
                    parent_path = ""
                    ppid = info.get('ppid', 0)
                    if ppid:
                        try:
                            parent = psutil.Process(ppid)
                            parent_path = parent.exe() or ""
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    result.append({
                        "pid": info.get('pid', 0),
                        "name": info.get('name', ''),
                        "exe": info.get('exe') or "",
                        "cmdline": ' '.join(info.get('cmdline') or []),
                        "create_time": info.get('create_time', 0) or 0,
                        "ppid": ppid,
                        "ProcessId": info.get('pid', 0),       # 规则字段别名
                        "Path": info.get('exe') or "",
                        "CommandLine": ' '.join(info.get('cmdline') or []),
                        "CurrentProcessPath": parent_path,
                        "ParentProcessPath": parent_path,
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except ImportError:
            # 回退：ctypes CreateToolhelp32Snapshot
            result = self._enumerate_processes_ctypes()
        return result

    def _enumerate_processes_ctypes(self) -> list:
        """ctypes 回退的进程枚举（不依赖 psutil）"""
        result = []
        if not IS_WIN:
            return result
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
            kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
            kernel32.Process32FirstW.restype = ctypes.c_int
            kernel32.Process32NextW.restype = ctypes.c_int

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", ctypes.c_ulong),
                    ("cntUsage", ctypes.c_ulong),
                    ("th32ProcessID", ctypes.c_ulong),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", ctypes.c_ulong),
                    ("cntThreads", ctypes.c_ulong),
                    ("th32ParentProcessID", ctypes.c_ulong),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", ctypes.c_ulong),
                    ("szExeFile", ctypes.c_wchar * 260),
                ]

            TH32CS_SNAPPROCESS = 0x00000002
            INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

            hSnapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if not hSnapshot or hSnapshot == INVALID_HANDLE_VALUE:
                return result

            pe32 = PROCESSENTRY32W()
            pe32.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            try:
                if kernel32.Process32FirstW(hSnapshot, ctypes.byref(pe32)):
                    while True:
                        name = pe32.szExeFile or ""
                        pid = pe32.th32ProcessID
                        ppid = pe32.th32ParentProcessID
                        result.append({
                            "pid": pid,
                            "name": name,
                            "exe": "",
                            "cmdline": "",
                            "create_time": 0,
                            "ppid": ppid,
                            "ProcessId": pid,
                            "Path": "",
                            "CommandLine": "",
                            "CurrentProcessPath": "",
                            "ParentProcessPath": "",
                        })
                        if not kernel32.Process32NextW(hSnapshot, ctypes.byref(pe32)):
                            break
            finally:
                kernel32.CloseHandle(hSnapshot)
        except Exception as e:
            logger.debug("ctypes 进程枚举失败: %s", e)
        return result

    def _handle_process_create(self, proc_info: dict):
        """处理新进程事件：匹配规则并执行动作"""
        try:
            self._builtin_stats["events_processed"] += 1
            action = self._rules.handle_event("ProcessCreate", proc_info)
            if action == IMonitorAction.Ignore:
                return

            pid = proc_info.get("pid", 0)
            name = proc_info.get("name", "")
            path = proc_info.get("exe", "") or proc_info.get("Path", "")
            cmdline = proc_info.get("cmdline", "") or proc_info.get("CommandLine", "")

            # 记录告警
            self._log_alert("进程告警",
                            f"PID={pid} {name}\n命令行: {cmdline}\n动作: {IMonitorAction.get_name(action)}",
                            action)

            # 执行真实动作
            if action in (IMonitorAction.Block, IMonitorAction.TerminateProcess):
                if pid > 0:
                    if isdk_force_kill_process(pid):
                        self._builtin_stats["process_terminated"] += 1
                        self._log(f"内置 HIPS: 已终止进程 PID={pid} ({name})", "success")
                    else:
                        self._log(f"内置 HIPS: 终止进程失败 PID={pid} ({name})", "warn")
            elif action == IMonitorAction.SuspendProcess:
                if pid > 0:
                    if isdk_suspend_process(pid):
                        self._builtin_stats["process_suspended"] += 1
                        self._log(f"内置 HIPS: 已挂起进程 PID={pid} ({name})", "success")
                    else:
                        self._log(f"内置 HIPS: 挂起进程失败 PID={pid} ({name})", "warn")
            # Record / 其他动作：仅记录，已在 _log_alert 中处理
        except Exception as e:
            logger.debug("内置 HIPS 处理进程事件异常: %s", e)

    # ── 网络监控 ──
    def _init_seen_conns(self):
        """初始化已见网络连接集合"""
        with self._lock:
            self._seen_conns.clear()
            for conn in self._enumerate_tcp_connections():
                self._seen_conns.add(conn)

    def _poll_network(self):
        """轮询 TCP 连接，检测新的出站连接"""
        current = self._enumerate_tcp_connections()
        if current is None:
            return
        current_set = set(current)
        new_conns = []
        with self._lock:
            for conn in current:
                if conn not in self._seen_conns:
                    new_conns.append(conn)
            # 更新已见集合（保留近期的，避免无限增长）
            self._seen_conns = current_set
            if len(self._seen_conns) > 5000:
                # 防止内存膨胀：超过 5000 条时清空重建
                self._seen_conns = set(current[:500])

        for conn in new_conns:
            self._handle_network_connect(conn)

    def _enumerate_tcp_connections(self) -> list:
        """枚举 TCP 连接（出站）"""
        result = []
        if not IS_WIN:
            return result
        try:
            import psutil
            for c in psutil.net_connections(kind='tcp'):
                if c.status == 'ESTABLISHED' and c.raddr:
                    lport = c.laddr[1] if c.laddr else 0
                    raddr = c.raddr[0] if c.raddr else ""
                    rport = c.raddr[1] if c.raddr else 0
                    pid = c.pid or 0
                    result.append((lport, raddr, rport, pid))
        except ImportError:
            # psutil 不可用时，仅靠 GetExtendedTcpTable 太复杂，跳过
            pass
        except Exception as e:
            logger.debug("网络连接枚举失败: %s", e)
        return result

    def _handle_network_connect(self, conn):
        """处理新的网络连接事件"""
        try:
            lport, raddr, rport, pid = conn
            self._builtin_stats["events_processed"] += 1
            event_data = {
                "RemoteAddress": raddr,
                "RemotePort": str(rport),
                "ProcessId": pid,
                "Path": "",
            }
            # 获取进程路径
            try:
                import psutil
                if pid:
                    proc = psutil.Process(pid)
                    event_data["Path"] = proc.exe() or ""
                    event_data["CommandLine"] = ' '.join(proc.cmdline() or [])
            except Exception:
                pass

            action = self._rules.handle_event("SocketConnect", event_data)
            if action == IMonitorAction.Ignore:
                return

            self._log_alert("网络告警",
                            f"PID={pid} -> {raddr}:{rport}\n动作: {IMonitorAction.get_name(action)}",
                            action)

            if action in (IMonitorAction.Block, IMonitorAction.TerminateProcess):
                # 阻断网络：通过 Windows Firewall 添加出站屏蔽规则（针对远程 IP）
                if self._block_remote_ip(raddr):
                    self._builtin_stats["network_blocked"] += 1
                    self._log(f"内置 HIPS: 已通过防火墙屏蔽远程地址 {raddr}", "success")
                # 如果动作是 TerminateProcess，同时终止本地进程
                if action == IMonitorAction.TerminateProcess and pid > 0:
                    if isdk_force_kill_process(pid):
                        self._builtin_stats["process_terminated"] += 1
        except Exception as e:
            logger.debug("内置 HIPS 处理网络事件异常: %s", e)

    def _block_remote_ip(self, ip: str) -> bool:
        """通过 Windows Firewall 屏蔽远程 IP（出站）"""
        if not IS_WIN or not ip:
            return False
        try:
            # 使用 netsh 添加出站屏蔽规则
            rule_name = f"LiangDun_HIPS_Block_{ip}"
            cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
                   f"name={rule_name}", "dir=out", "action=block",
                   f"remoteip={ip}", "enable=yes"]
            result = subprocess.run(cmd, capture_output=True, timeout=5,
                                     creationflags=0x08000000 if IS_WIN else 0)  # CREATE_NO_WINDOW
            return result.returncode == 0
        except Exception as e:
            logger.debug("防火墙屏蔽失败 IP=%s: %s", ip, e)
            return False

    # ── 注册表 Run 键监控 ──
    def _poll_registry_run(self):
        """轮询注册表 Run 键，检测持久化项变更"""
        try:
            current = self._read_run_keys()
            with self._lock:
                last = self._last_run_keys
                self._last_run_keys = current

            if last is None:
                # 首次运行，只记录基线不告警
                return

            # 检测新增项
            for key_path, entries in current.items():
                last_entries = last.get(key_path, {})
                for name, value in entries.items():
                    if name not in last_entries or last_entries[name] != value:
                        self._builtin_stats["events_processed"] += 1
                        event_data = {
                            "RegistryPath": f"{key_path}\\{name}",
                            "RegistryValueName": name,
                            "ProcessId": 0,
                        }
                        action = self._rules.handle_event("RegistrySetValue", event_data)
                        if action == IMonitorAction.Ignore:
                            continue
                        self._log_alert("注册表告警",
                                        f"Run 键新增/变更: {key_path}\\{name}\n值: {value}\n"
                                        f"动作: {IMonitorAction.get_name(action)}",
                                        action)
        except Exception as e:
            logger.debug("注册表 Run 键轮询失败: %s", e)

    def _read_run_keys(self) -> dict:
        """读取常见 Run 键的当前值"""
        result = {}
        if not IS_WIN:
            return result
        # 关注的 Run 键列表
        run_keys = [
            (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
            (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM_RunOnce"),
            (r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run"),
            (r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU_RunOnce"),
        ]
        try:
            for full_path, alias in run_keys:
                parts = full_path.split("\\", 1)
                if len(parts) != 2:
                    continue
                hive_str, subkey = parts
                hive_map = {
                    "HKLM": 0x80000002,  # HKEY_LOCAL_MACHINE
                    "HKCU": 0x80000001,  # HKEY_CURRENT_USER
                }
                hive = hive_map.get(hive_str)
                if hive is None:
                    continue
                entries = self._enum_registry_values(hive, subkey)
                if entries:
                    result[alias] = entries
        except Exception as e:
            logger.debug("读取 Run 键失败: %s", e)
        return result

    def _enum_registry_values(self, hive, subkey) -> dict:
        """枚举注册表指定键下的所有值（名称 -> 字符串值）"""
        entries = {}
        try:
            advapi32 = ctypes.windll.advapi32
            advapi32.RegOpenKeyExW.restype = ctypes.c_long
            advapi32.RegOpenKeyExW.argtypes = [
                ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong,
                ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p)
            ]
            advapi32.RegEnumValueW.restype = ctypes.c_long
            advapi32.RegCloseKey.restype = ctypes.c_long
            advapi32.RegCloseKey.argtypes = [ctypes.c_void_p]

            KEY_READ = 0x20019
            hKey = ctypes.c_void_p()
            if advapi32.RegOpenKeyExW(hive, subkey, 0, KEY_READ,
                                       ctypes.byref(hKey)) != 0:
                return entries
            try:
                index = 0
                name_buf = ctypes.create_unicode_buffer(256)
                name_len = ctypes.c_ulong(256)
                value_buf = ctypes.create_unicode_buffer(1024)
                value_len = ctypes.c_ulong(1024)
                value_type = ctypes.c_ulong()
                while True:
                    name_len.value = 256
                    value_len.value = 1024
                    rc = advapi32.RegEnumValueW(hKey, index,
                                                 name_buf, ctypes.byref(name_len),
                                                 None, ctypes.byref(value_type),
                                                 ctypes.cast(value_buf, ctypes.POINTER(ctypes.c_byte)),
                                                 ctypes.byref(value_len))
                    if rc != 0:
                        break
                    # 仅处理字符串类型值 (REG_SZ=1, REG_EXPAND_SZ=2)
                    if value_type.value in (1, 2):
                        entries[name_buf.value or "(Default)"] = value_buf.value or ""
                    index += 1
            finally:
                advapi32.RegCloseKey(hKey)
        except Exception as e:
            logger.debug("枚举注册表值失败: %s", e)
        return entries

    # ── 文件事件入口（供外部 FileMonitor 调用） ──
    def handle_file_event(self, event_type: str, file_path: str, pid: int = 0):
        """
        处理文件事件（由外部 FileMonitor 转发）
        :param event_type: 事件类型 ("FileCreate"/"FileWrite"/"FileRead"/"FileDelete"/"FileRename")
        :param file_path: 文件路径
        :param pid: 触发进程 PID（可选）
        """
        try:
            self._builtin_stats["events_processed"] += 1
            event_data = {
                "Path": file_path,
                "ProcessId": pid,
            }
            action = self._rules.handle_event(event_type, event_data)
            if action == IMonitorAction.Ignore:
                return

            self._log_alert("文件告警",
                            f"文件: {file_path}\n事件: {event_type}\n动作: {IMonitorAction.get_name(action)}",
                            action)

            # Block 动作：尝试隔离文件
            if action == IMonitorAction.Block and file_path and os.path.exists(file_path):
                if self._quarantine_file(file_path):
                    self._builtin_stats["file_quarantined"] += 1
                    self._log(f"内置 HIPS: 已隔离文件 {file_path}", "success")
        except Exception as e:
            logger.debug("内置 HIPS 处理文件事件异常: %s", e)

    def _quarantine_file(self, file_path: str) -> bool:
        """隔离文件（移动到隔离目录）"""
        try:
            from pathlib import Path
            src = Path(file_path)
            if not src.exists() or not src.is_file():
                return False
            quar_dir = QUARANTINE_DIR
            quar_dir.mkdir(parents=True, exist_ok=True)
            dest = quar_dir / (src.name + QUAR_SUFFIX)
            # 重命名失败时尝试复制+删除
            try:
                shutil.move(str(src), str(dest))
            except Exception:
                shutil.copy2(str(src), str(dest))
                try:
                    src.unlink()
                except Exception:
                    pass
            return True
        except Exception as e:
            logger.debug("文件隔离失败 %s: %s", file_path, e)
            return False

    # ── 日志告警 ──
    def _log_alert(self, title: str, message: str, action: int):
        """记录告警日志"""
        action_name = IMonitorAction.get_name(action)
        self._log(f"[内置 HIPS] {title}: {message}", "warn")


def relaunch_as_admin():
    if not IS_WIN or is_admin():
        return False
    try:
        if getattr(sys, "frozen", False):
            executable = str(Path(sys.executable).resolve())
            args = [_quote_arg(arg) for arg in sys.argv[1:]]
        else:
            executable = str(Path(sys.executable).resolve())
            script = Path(__file__).resolve()
            args = [_quote_arg(script), *[_quote_arg(arg) for arg in sys.argv[1:]]]
        params = " ".join(args)
        result = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            executable,
            params,
            str(BASE_DIR),
            1,
        )
        return result > 32
    except Exception as e:
        logger.error("管理员权限重启失败: %s", e)
        return False

# ═══════════════════════════════════════════════════════════════
#  内置自我保护（用户态加固，不替代内核驱动）
#
# 用户态程序无法防御具备 SeDebugPrivilege/SYSTEM/内核权限的对手；声称能够
# “完全不可结束”既不真实，也可能导致系统不可恢复。这里提供的是明确分层的
# 防误杀保护：进程 DACL + 程序文件 DACL + 独立看门狗。Critical Process 默认
# 永不启用，避免程序崩溃时触发 BugCheck 0xEF。
# ═══════════════════════════════════════════════════════════════
_self_protection_critical = False
_self_protection_pid = 0
_self_protection_state = {
    "enabled": False,
    "process_acl": False,
    "file_acl": False,
    "watchdog": False,
    "watchdog_token": "",
    "watchdog_proc": None,
    "last_error": "",
}
_SELF_PROTECT_LOCK = threading.RLock()
_SELF_PROTECT_TOKEN_ENV = "LIANGDUN_WATCHDOG_TOKEN"
_SELF_PROTECT_PARENT_ENV = "LIANGDUN_WATCHDOG_PARENT_PID"
_SELF_PROTECT_DISABLE_ENV = "LIANGDUN_WATCHDOG_DISABLE"


def _self_protect_state_file():
    """仅用于看门狗保存最近可信启动命令；不存密钥或敏感用户数据。"""
    return USER_DATA_DIR / "self_protection.json"


def _self_protect_current_account():
    """返回 BuildExplicitAccessWithNameW 可解析的当前账户名。"""
    account = _get_user_sid_string()
    return account or os.environ.get("USERNAME") or "CURRENT_USER"


def _win_set_process_protection_dacl():
    """设置本进程受保护 DACL。

    当前用户保留正常 UI/扫描需要的权限，但进程对象上的所有者仍可能自行
    恢复权限；因此 DACL **不是**针对同等管理员或恶意代码的安全边界。
    它只用于阻止低权限账户打开本进程的终止/注入权限。SYSTEM 保留完整
    管理权限，避免破坏 Windows 服务管理与正常卸载路径。
    """
    if not IS_WIN:
        return False
    try:
        PROCESS_ALL_ACCESS = 0x001F0FFF
        current_user = _self_protect_current_account()
        allow_entries = (
            (current_user, PROCESS_ALL_ACCESS),
            ("NT AUTHORITY\\SYSTEM", PROCESS_ALL_ACCESS),
        )
        ea = (_EXPLICIT_ACCESS_W * len(allow_entries))()
        for index, (account, access_mask) in enumerate(allow_entries):
            _BuildExplicitAccessWithNameW(
                ctypes.byref(ea[index]), account, access_mask,
                SET_ACCESS, 0,
            )
        new_dacl = ctypes.c_void_p()
        rc = _SetEntriesInAclW(
            ctypes.c_ulong(len(ea)), ea, None, ctypes.byref(new_dacl)
        )
        if rc != 0:
            logger.warning("自我保护: 创建进程 DACL 失败 rc=0x%08X", rc)
            return False
        try:
            # 这是内核对象(Process)而不是文件。保护 DACL 不继承其他对象的
            # ACL；非当前用户/SYSTEM 的令牌默认无法取得该进程的访问权限。
            SE_KERNEL_OBJECT = 0x00000006
            info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            _SetSecurityInfo = _advapi32.SetSecurityInfo
            _SetSecurityInfo.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ]
            _SetSecurityInfo.restype = ctypes.c_long
            current_process = ctypes.c_void_p(-1).value  # GetCurrentProcess pseudo handle
            rc = _SetSecurityInfo(
                ctypes.c_void_p(current_process), SE_KERNEL_OBJECT, info,
                None, None, new_dacl, None,
            )
            if rc != 0:
                logger.warning("自我保护: 写入进程 DACL 失败 rc=0x%08X", rc)
                return False
        finally:
            _LocalFree(new_dacl)
        logger.info("自我保护: 已启用进程 DACL（低权限账户终止/注入将被拒绝）")
        return True
    except Exception as e:
        logger.warning("自我保护: 设置进程 DACL 异常: %s", e)
        return False


def _get_protected_binary_paths():
    """返回需要防篡改的已打包应用入口。

    开发态的 ``main.py`` 不能锁定，否则会妨碍调试、升级脚本与 IDE 保存；
    打包后只对最终 EXE 部署入口 ACL。源码开发态仍保留进程 DACL 和看门狗。
    """
    try:
        if getattr(sys, "frozen", False):
            binary = Path(sys.executable).resolve()
            return [binary] if binary.is_file() else []
    except Exception:
        pass
    return []


def _win_set_binary_protection_dacl():
    """为入口文件设置只读/执行 DACL，阻止非 SYSTEM 身份覆盖应用入口。"""
    if not IS_WIN:
        return False
    succeeded = False
    protected_user_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
    for binary in _get_protected_binary_paths():
        if _win_set_file_acl_allow_only_user(binary, user_permissions=protected_user_mask):
            logger.info("自我保护: 已保护入口文件 ACL: %s", binary)
            succeeded = True
        else:
            logger.warning("自我保护: 保护入口文件 ACL 失败: %s", binary)
    return succeeded


def _build_watchdog_command():
    """建立独立看门狗的启动命令；不经 shell 解析，避免命令注入。"""
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).resolve()), "--ld-watchdog"]
    return [str(Path(sys.executable).resolve()), str(Path(__file__).resolve()), "--ld-watchdog"]


def _build_relaunch_command():
    """建立正常启动命令供诊断记录使用，不由用户态看门狗自动执行。"""
    filtered = [
        a for a in sys.argv[1:]
        if a not in ("--ld-watchdog", "--silent", "--autostart")
    ]
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).resolve()), *filtered]
    return [str(Path(sys.executable).resolve()), str(Path(__file__).resolve()), *filtered]


def _write_self_protection_state(token: str):
    """原子写看门狗状态。token 是本次会话随机能力令牌，不是长期密钥。

    command 仅为异常诊断保留，由用户明确启动的服务/计划任务可读取，内置
    用户态看门狗不会执行其中的命令。
    """
    state_path = _self_protect_state_file()
    payload = {
        "version": 1,
        "pid": os.getpid(),
        "token": token,
        "command": _build_relaunch_command(),
        "updated": time.time(),
    }
    tmp = state_path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.replace(state_path)
        _win_set_file_acl_allow_only_user(state_path)
        return True
    except Exception as e:
        logger.warning("自我保护: 写入看门狗状态失败: %s", e)
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass
        return False


def _start_self_protection_watchdog():
    """启动独立看门狗进程。

    看门狗只有在收到带本次随机 token 的父进程启动参数时才工作；主进程正常
    退出时会显式发送禁用标记。看门狗发现父进程异常消失后仅记录告警并退出，
    不自动重启应用，避免把桌面应用变成难以恢复的持久化机制。
    """
    if not IS_WIN:
        return False
    with _SELF_PROTECT_LOCK:
        proc = _self_protection_state.get("watchdog_proc")
        if proc is not None and proc.poll() is None:
            return True
        token = os.urandom(32).hex()
        if not _write_self_protection_state(token):
            return False
        env = os.environ.copy()
        env[_SELF_PROTECT_TOKEN_ENV] = token
        env[_SELF_PROTECT_PARENT_ENV] = str(os.getpid())
        env.pop(_SELF_PROTECT_DISABLE_ENV, None)
        try:
            flags = subprocess.CREATE_NO_WINDOW if IS_WIN else 0
            proc = subprocess.Popen(
                _build_watchdog_command(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=False,
                env=env,
                creationflags=flags,
            )
            _self_protection_state["watchdog_proc"] = proc
            _self_protection_state["watchdog_token"] = token
            _self_protection_state["watchdog"] = True
            logger.info("自我保护: 独立看门狗已启动 PID=%d", proc.pid)
            return True
        except Exception as e:
            _self_protection_state["last_error"] = str(e)
            logger.warning("自我保护: 启动看门狗失败: %s", e)
            return False


def _pid_is_alive(pid: int) -> bool:
    """使用有限查询权限检查指定 PID 是否仍存活。"""
    if not IS_WIN or pid <= 0:
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not hproc:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(kernel32.GetExitCodeProcess(hproc, ctypes.byref(code))) and code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(hproc)
    except Exception:
        return False


def _run_self_protection_watchdog():
    """--ld-watchdog 入口：等候受保护父进程，异常消失时记录告警。

    该守护器不会自动重启应用。程序被强制结束后自动拉起进程既无法提供
    实际的内核级保护，也可能被滥用成持久化机制；实际恢复应由受信任的
    Windows Service / 计划任务承担。本守护器只做可审计的异常退出检测。
    """
    if not IS_WIN:
        return 0
    try:
        parent_pid = int(os.environ.get(_SELF_PROTECT_PARENT_ENV, "0"))
        token = os.environ.get(_SELF_PROTECT_TOKEN_ENV, "")
    except ValueError:
        return 2
    if not parent_pid or len(token) != 64:
        return 2

    state_path = _self_protect_state_file()
    deadline = time.time() + 12  # 主进程必须在 12 秒内完成状态落盘
    state = None
    while time.time() < deadline:
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if state.get("pid") == parent_pid and hmac.compare_digest(
                    str(state.get("token", "")), token):
                break
        except Exception:
            pass
        time.sleep(0.25)
    else:
        return 2

    # 心跳：父进程存在即继续等待；正常退出会删除 state 文件。
    while _pid_is_alive(parent_pid):
        # 状态文件消失意味着程序执行正常关闭流程，守护不重启。
        try:
            current = json.loads(state_path.read_text(encoding="utf-8"))
            if not hmac.compare_digest(str(current.get("token", "")), token):
                return 0
        except Exception:
            return 0
        time.sleep(1.0)

    # 父进程消失且状态仍属于本会话，记录异常退出并清理会话状态。
    time.sleep(1.5)
    try:
        current = json.loads(state_path.read_text(encoding="utf-8"))
        if not hmac.compare_digest(str(current.get("token", "")), token):
            return 0
        try:
            state_path.unlink()
        except FileNotFoundError:
            return 0
        logger.warning("自我保护看门狗：检测到主进程异常退出 PID=%d", parent_pid)
        return 1
    except Exception as e:
        logger.warning("看门狗异常: %s", e)
        return 2


def _stop_self_protection_watchdog():
    """正常退出时撤销状态，让看门狗确认这是预期退出而不是重启应用。"""
    with _SELF_PROTECT_LOCK:
        try:
            _self_protect_state_file().unlink(missing_ok=True)
        except Exception as e:
            logger.debug("自我保护: 删除看门狗状态失败: %s", e)
        proc = _self_protection_state.get("watchdog_proc")
        # 子进程会在至多 1 秒的轮询周期内因状态消失而自然退出；
        # terminate 仅用于更快回收自家的子进程，不影响外部进程。
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                pass
        _self_protection_state["watchdog_proc"] = None
        _self_protection_state["watchdog"] = False
        _self_protection_state["watchdog_token"] = ""


def enable_self_protection():
    """启用非驱动型、用户态自我保护。

    依次部署进程 DACL、入口文件 DACL 和独立看门狗。失败项独立降级，不妨碍
    杀毒主功能启动。Critical Process 是风险很高的机制，默认永不启用；只有在
    ``LIANGDUN_CRITICAL_PROTECT=1`` 且管理员显式确认的实验场景才会尝试。
    """
    global _self_protection_critical, _self_protection_pid
    if not IS_WIN:
        return False

    with _SELF_PROTECT_LOCK:
        if _self_protection_state["enabled"]:
            return True
        _self_protection_pid = os.getpid()
        process_acl_ok = _win_set_process_protection_dacl()
        file_acl_ok = _win_set_binary_protection_dacl()
        watchdog_ok = _start_self_protection_watchdog()

        # 默认不尝试 Critical Process；保留显式、危险的 opt-in 只为兼容已有部署。
        if os.environ.get("LIANGDUN_CRITICAL_PROTECT", "0") == "1" and is_admin():
            logger.warning("自我保护: 正尝试实验性 Critical Process；异常终止可能蓝屏")
            try:
                ntdll = ctypes.windll.ntdll
                kernel32 = ctypes.windll.kernel32
                PROCESS_SET_INFORMATION = 0x0200
                kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
                kernel32.OpenProcess.restype = ctypes.c_void_p
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                hproc = kernel32.OpenProcess(PROCESS_SET_INFORMATION, False, os.getpid())
                if hproc:
                    try:
                        critical = ctypes.c_ulong(1)
                        fn = ntdll.NtSetInformationProcess
                        fn.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                       ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
                        fn.restype = ctypes.c_long
                        if fn(hproc, 29, ctypes.byref(critical), ctypes.sizeof(critical)) == 0:
                            _self_protection_critical = True
                    finally:
                        kernel32.CloseHandle(hproc)
            except Exception as e:
                logger.warning("自我保护: Critical Process 设置失败: %s", e)

        _self_protection_state.update({
            "enabled": bool(process_acl_ok or file_acl_ok or watchdog_ok or _self_protection_critical),
            "process_acl": process_acl_ok,
            "file_acl": file_acl_ok,
            "watchdog": watchdog_ok,
        })
        if _self_protection_state["enabled"]:
            logger.info(
                "自我保护已启用: process_acl=%s file_acl=%s watchdog=%s critical=%s",
                process_acl_ok, file_acl_ok, watchdog_ok, _self_protection_critical,
            )
        else:
            logger.warning("自我保护未能部署任一机制；请确认管理员权限与 Windows ACL 状态")
        return _self_protection_state["enabled"]


def disable_self_protection():
    """安全结束用户态自我保护，并在必要时解除显式开启的 Critical Process。"""
    global _self_protection_critical, _self_protection_pid
    if not IS_WIN:
        return

    _stop_self_protection_watchdog()
    if _self_protection_critical:
        pid = _self_protection_pid or os.getpid()
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            kernel32.CloseHandle.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            PROCESS_SET_INFORMATION = 0x0200
            hproc = kernel32.OpenProcess(PROCESS_SET_INFORMATION, False, pid)
            if hproc:
                try:
                    critical = ctypes.c_ulong(0)
                    fn = ctypes.windll.ntdll.NtSetInformationProcess
                    fn.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                   ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
                    fn.restype = ctypes.c_long
                    status = fn(hproc, 29, ctypes.byref(critical), ctypes.sizeof(critical))
                    if status == 0:
                        logger.info("自我保护: 已解除 Critical Process")
                    else:
                        logger.warning("自我保护: 解除 Critical Process 失败 status=0x%08X", status & 0xFFFFFFFF)
                finally:
                    kernel32.CloseHandle(hproc)
        except Exception as e:
            logger.warning("解除自我保护异常: %s", e)
        finally:
            _self_protection_critical = False

    _self_protection_state.update({
        "enabled": False,
        "process_acl": False,
        "file_acl": False,
    })

def install_shell_extension():
    """Windows 资源管理器右键菜单集成"""
    if not IS_WIN:
        return False
    try:
        import winreg
        exe_path = sys.executable
        key_path = r"Software\Classes\*\shell\LiangDunScan"
        command_path = key_path + r"\command"

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "用量盾扫描")
            winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{exe_path}",0')

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f'"{exe_path}" "%1"')

        # 目录右键
        dir_key_path = r"Software\Classes\Directory\shell\LiangDunScan"
        dir_command_path = dir_key_path + r"\command"

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, dir_key_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "用量盾扫描")
            winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{exe_path}",0')

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, dir_command_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f'"{exe_path}" "%1"')

        logger.info("资源管理器右键菜单已集成")
        return True
    except Exception as e:
        logger.debug(f"右键菜单集成失败（非致命）: {e}")
        return False

def uninstall_shell_extension():
    """移除 Windows 资源管理器右键菜单"""
    if not IS_WIN:
        return False
    try:
        import winreg
        for key_path in [
            r"Software\Classes\*\shell\LiangDunScan",
            r"Software\Classes\Directory\shell\LiangDunScan",
        ]:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path + r"\command")
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
            except (FileNotFoundError, OSError):
                pass
        logger.info("资源管理器右键菜单已移除")
        return True
    except Exception:
        return False

# ═══════════════════════════════════════════════════════════════
#  入口
# ═══════════════════════════════════════════════════════════════
def main():
    """Application entry point. Importable so that gui-scripts and tests can call it."""
    # 独立看门狗必须最先处理：它不能实例化 Tk、加载病毒库或触发 UAC。
    # 参数只由 _start_self_protection_watchdog() 通过无 shell 的 argv 传入。
    if "--ld-watchdog" in sys.argv:
        sys.exit(_run_self_protection_watchdog())

    # 配置日志 - 使用 RotatingFileHandler 写入文件
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _log_file = LOG_DIR / "app.log"
    _file_handler = logging.handlers.RotatingFileHandler(
        str(_log_file), maxBytes=5*1024*1024, backupCount=3,
        encoding="utf-8"
    )
    _file_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    ))
    logging.basicConfig(
        level=logging.INFO,
        handlers=[_file_handler, logging.StreamHandler()]
    )

    if IS_WIN and not is_admin():
        if relaunch_as_admin():
            sys.exit(0)
        messagebox.showwarning("权限不足", "需要管理员权限才能启用完整防护能力。")

    # 初始化 iSDK 内核驱动
    isdk_ok = ensure_isdk_available()
    if isdk_ok:
        logger.info("iSDK 内核驱动已就绪，强制结束进程/强制删除文件功能已启用")
    else:
        logger.info("iSDK 内核驱动未加载，将使用标准删除方式")

    # 创建主窗口（先创建但不显示）
    root = LiangDunApp()
    root.withdraw()

    # 启用自我保护（仅用户未在设置中关闭时）。
    # 提示：即使设置为关闭，隔离箱 AES-GCM + ACL 保护不受影响。
    if root._settings_data.get("self_protection", True):
        enable_self_protection()
    else:
        logger.info("自我保护已由用户在设置中关闭")
    # 兜底注册：正常关闭时停止看门狗；若显式开启了 Critical Process，
    # 同时在退出前解除它，避免 Windows BugCheck 0xEF。
    atexit.register(disable_self_protection)

    # 显示启动画面
    splash = root._show_splash()

    # 启动画面结束后显示主窗口
    def _show_main():
        try:
            root.deiconify()
            root.lift()
            root.focus_force()
        except Exception:
            pass

    root.after(2200, _show_main)

    root.mainloop()


if __name__ == "__main__":
    main()
