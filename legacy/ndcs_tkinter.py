#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Network Device Configurator System (NDCS)
-----------------------------------------
โปรแกรม Config อุปกรณ์เครือข่ายผ่าน SSH ด้วย Python + Netmiko
ส่วนติดต่อผู้ใช้ (GUI) ออกแบบตาม Mockup ในรายงานโครงงาน (รูปที่ 3-11)

ติดตั้ง :  pip install netmiko
รัน     :  python legacy/ndcs_tkinter.py  (เวอร์ชัน Desktop เดิม - เลิกพัฒนาแล้ว ใช้เว็บแทน)
"""

import base64
import hashlib
import hmac
import ipaddress
import os
import queue
import re
import secrets
import sqlite3
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from cryptography.fernet import Fernet

from netmiko import ConnectHandler
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

# --------------------------------------------------------------------------
#  Theme (สีและฟอนต์อ้างอิงจาก Mockup)
# --------------------------------------------------------------------------
NAVY = "#0a0066"
PAGE_BG = "#d9d9d9"
PANEL_BG = "#ffffff"
PANEL_BORDER = "#b8b8b8"
GREEN = "#279100"
RED = "#bd1717"
ORANGE = "#c26700"
GREY_BTN = "#777777"
GREY_DISABLED = "#b2b2b2"
STATUS_BG = "#e6e6e6"

FONT = ("Times New Roman", 12)
FONT_BOLD = ("Times New Roman", 13, "bold")
FONT_TITLE = ("Times New Roman", 14)
FONT_MONO = ("Consolas", 11)

LOGO_B64 = "iVBORw0KGgoAAAANSUhEUgAAADgAAAA4CAIAAAAn5KxJAAAaa0lEQVR42q16d5Rb133m797X0PsMZgbTey9sM2wa9rCL6pbWliU7lmU762yx9zj22nuS7Hrj3XOU2No4cpGSSLFMS4pKaKqSIsUqzrBMb5iOMgMMMOh4eO3e/QMckpYlr5TNOzgADt7Dw4fv/r5fvcgAT8C/wUHpJ5xAH3n91x7s/w84ApQiyrGM2aq3O8wuh9lo1Ak6lmWRlCO5nBSLZ1ciiWRcFDMSBcCA0b8W8S2g9DMABEoBOD1TXebs2VLV01Pe1GC12bIWJsVSkcESRlQjrIp0IjEms5bgEr16PXDx/NzgcCCVFJEGQD8rXITWlv7TAmV4VFHl3Lq1au+Ooo4mwmiBleDcwmwwuJyJriqJpJKTKKWUYZHJyDhsnNulKy+3l1RWGG1VoaTj9AexU+/PDdzw59LqZyHnE4Gi3/0EAQBFpKLa+dBDG+47bLfz47PD/R9ejV4Z1qYDXDLDiDIiBNE1Y2QYZLEYKdBcJq3nSYFd7Wogmzv5zg2N5uKe/gnrc88OnD83oeQ+JbefDigBanXo77+/8/F/V+zAo5cvDLx7fnV4mgnFWFnB9I6rb76htKGh7MjdPb/59Vl/IJpXGkJg1mu1pcr29dyeneWOsp6zVw2/fHZodDRAFfpvsfQYmttLvv+93o7KuaFL7x3/baJvXEikMQV6SxmYwVaLAWHEcSzD4FRKLC8vtFoNgwOzuZyiadqd9+NY6ilQ79sNdx9uAdfup3++8KsXriqi9oeBMhys/2TRAMujPfsaf/K/txTC28//w+mf/BqGZnlJQQAUIcQLbHGJU9Dxmzc3HTi4qby84IGH7tq4qUEQuAMHNzIMW1zicDhMiqKVV7hzOUmWVQBKCIpnmGvjzOiYr0w38OAD7WV1bddv+LNZBX0KoL9/DeL1zBe/1PNn3/Qsjb/21M+8Jy/p4mkGIQAAg0Hf2VXT1lZVXOLctKmhpa2ystKtKGpDY1kqKfZfmTAYBZZhq6uLWJ4pKnbs27eO41mb3STmlJwoIQCNQHCFuz6hMdnJe/YZmjd0D41EYqtZ9FkZpZh+5cmt/+VJ++jFf/qfz8SujvOyggEAIWTU6x770r4jd29JpTLHXzzT1FxhtuhNJsOHl8bGxxYvXx5bWUkUuGyx1WR7Z43bba+pLbbaTLHVVGdnjbvIjhGztLSKEFAKqQwenCTJ0OSRXnX9jt1nzy9kU/LHAv14P8rr2fse7PrTL1kunHzhb14QZwICBQCgBoNu5+4us8XgKS3gWIZS4HnugzMDOp2gyHJkJQpUy0vnDb8fIXz5wrDFZqptKLPbTC6X1TsVSCQytXXFqqKwLDs6Oq/IakrEv3pXL2sD33jS+KMf7vne988EfXH0e87g4xhFsHtfw1/+WcWNMy899Xx2JsDn/4TNZurd0ZHLyTlR0jRytW/i4sXReDyjSmmHfqXQHCtyqMVOUuQiRS5S5NDcDsVhSLN0dcobujHgD4cSkqI0NpQlk9menqbenW2Kok17AwCIAlpYwulV37FdbFlj9+nT00Sln8TommMBKCgxfOc/d8THf/7j59Nen4BuojR+7RtH9QZhasr3+quXFopD0zNBHae0VqrrG7WU4hSs1Q1tbaXVVTabhWGYZCIT9PknR0eXfZPN1UuZTPryqDgxjhbnQ/UNZeVVRdf6J212U3GJKxZLSzlJVLiXTqMi+5lHnygY+cr2X/z0HNHonXkC+xGZm63Cn/+3A2at73/8Y8rrExACoFBZ5W5uqYwnMpjBBQU2gWdDgYWOGq2uxtnS2VrR2FlTX+cucun1PMtihG7eX1WbZXlXJJKYmZqfGR81FdyY8S74lpcHB7JjowvrNtR1dNbsP7jprZNXXnnp3J596zVNPX7qqsdz9pt//Oj4WM2509OftPQIM+j+B9d99XPMK78+8fIpLichjZBCt+3A4U0lJS4E4PUG3nv3Og+RLW3Zxs5NDzz2+K6D++oba10um07HsSxzCyVCiGEwz7NWq6G8oqS5vam+tSMrc5Bd4FFyelEjGrXZTDzPpFOibzGye+86QeC8M/Hp2Whvi7+qddt7788quVuR7jZQCgAlZdbvfmddZu74j5+XVhLsXb1t3T1NDqf1j/ZvSCayp969NnhjhqPRresN7dvu/8ITX6hrKBcEHt8mcS3jowTg9m9gjDiOtTssm3raka5QSvotfHRyNjM2FiwpcS4shHbvXXfjmvfNk33JZHY1iUEO3XukZn7JOjoWXIspd/hRAnTf/tqjdyX//vmB80MCy3OHj/S4XBaM0fDwfCQcHx2ds+li2zYadx19aM+hPRaLAWOM8UflSTVJDVwFomK97RZWSoEQKstKaVmR2Vm2HPDzdHUljsKh5M5dnRfOj9TVe8LhWDKR1QhaijJdNYn1vXe9/c6smNXQR/yoDNJTP9qzOvf+T14UMzlMCQ2HExqhgwOzBw9tunhhJBkLdreh3ru/XNPQ8PrL54euz2azuaISJ8cxlAJCN5eFJINi38+BqKy7BQBrhE6N+4YGZsZHFt4+2Tc2urBhU2NX96aZ8VE1F5vzq9msvG//BkHgfb6VeDxdVGSPJwhPw8cOVvgiBcODfgT49tITULdvq//aYwXHX/zg4jCLAFGA2noPojS8HBscmFkOhjY20d5D99z38NG+S+PbdrTXNZTNz4X6Lo8BQlargec5AASAsGBmzCXYVICNbo0iv2/lv3//+ZdfPNvYUn7k2BaDURfwR7q3tGDeLK4MJZJiPMNs3FTvclnFnBxdSdx9z9aCQtvQiL+7IVZcv/n0+3OSqN5klALV6dkf/MVRs3L+ueOBUIwFAIzQ1q3NDod5/Yb6vv4pjyO+/a72Yw9/zmwxzc8uV1YXl1cU1jeWesoKpif9E2O+wiK7wSBQShFCAEhZHibZSGAVX7ww7il1bd7acujYZnexPbqSJIRWVhc5C5zT86IaH5nzy8mUajTp4rF0Y3NFIpFRZGV6Jl5gXO7tbTpzORVaSgMgnDehyuqCzT2WsYGh+WUGABgG92xuQoBa26pFUWJItrVO2Ni7r8DtwhhZ7aaf/vi1Dz8cJxSKip07965zOC0v/v1701MBQiglGjA8W7kjubxIp0/s2F736Jf3P/zFPa4CK6Xg94VLPE6EkN1uvu+Ruzlrncel9l2ZVGStrKxgaGD6nbf6336zPxrLXRwAlPO2NBcAEADIh29obi6yo5kbo6mMyAABo0lXWeXe2N3gclk+ODtY4shUN3W0drayLAYAs0n39m/7X3j23WQigxDo9Xzvro79R7uv9k3e6J9SorNSPHRjODwQq3G7rS5pkMUEY0Qp9U76czml2OPMy6uiwnXoniMet8AyZHEx7HBaj92zbeu2FkIoAEz5uIUZf1ebQ2MIAMUAwAm4qcUlrtwYn2dkDQGAp7Sga13d/Fz4yofjAV+4ogQ3r9vucFryvqamruTb332otNR1yythjOrqSvbs60KJ2VxoemhaWlqObdzawbmbVf9VUEUASCazb/7Lh+1dNUaTPs8OAGzoafWUFzkt2sT4otmiq6wq4nmWUoIAognWOxNtb7UKPM4zSnmOKSnhlwM+f5hFgCiCcDh+4dyILMvj44s6XrI6i1o7m255S5PZcN/nejdtaRobWciXyZRQTdNssNRQmLk2J5w5O9bcWmFCcWn8DU3JaQRpGum/PNHQVFZbV4IQojRfB1Cr3eIura4ukf3+2Pmzw5cvjjIs27murrKqiFA8syB5CpHZoKNAWABgeVxo0VajyZUYmy8Qa2uKK6vdgUBkatJv0pPK2lq7w5oPuoqiiqKUSUkWq+H029cjkSTD4FxGcjtxu21hSqy+NhTgsJb1ns0ueBEh03jL9Ct9GVFZXFj+o4MbF+dDiwthhsHdW5p5nhUEvris0mJELNYMRl1zS2VOkl0Oi9Vq/On/eSMYVjiUrKsruhyZZTEG3sDYTerSbE6UeAQII9iwoWHPnnX/+A/vZtNiiYeWVVQIApfLKbPTgdHhhVxOwghzHK6qKX7/vWsHDnWv72kwZcdk31xp887H21pQblUXPEXdR8BeW4s4U3D19ZfPNTaVh0OJG9emT7x2SRSlv/7pn7S2VTEMLiwuFgTOqNdWV1PBYDQWSweCkUQyw7BsPEVkKVnbWHzpQy8LACwHDNYicYWCAEAJhYuXRiVZCS2vakSzmpDZ7sjl5NPvXtMIbe+qdjoteoOQj+zrNtZfvjBaXavKqYTRf8rA5PQ9TzJWt6I0pKZPp2wpe826keHZxuaKPQc2cBybSmZKywoT8fTo8Hx8Nb1tR5vV4WA5hsfKxfMjgwOzUk7O5WSiEUXVRAlyUtbhLEJAWQDKMIAQzeZup4AD172D16cppQwDOh4LgjAxuijL6sHD3Xqj7s6AWVtfEo0mn/nx649+fotz3eNIk2hmhRCNq9xm4Qzc0G8S6QWLobZ37yaO5wGow2k5fGwzAI3H0i88957dYRZ0AsYIY0hncplM7lZOAwCqSlVVs1gNAATf6n2g/GmUPzAghDAGQIAAENIZBFnSAoGomJUIITdzDwoUaE6UiksLvAsJsfJeofPz6soEJRoAozhaZ3X7+NRMj/UakwsB1W5+hVJRlFbCCZ5nWRajW7+xdmCMAaGbDwBAFICyFKimEQCs1yNKCf3dKo8iyEmaqkh19R6g0Hd5PLS8Wltf2t5Z4yq06nT89FQg6I8+/sSBhdml/osD291jrMHG2soVTTtzahAhS+O2r8LorzJn/8q46/tU74rFUgP904MDs55S1449nbX1nuGhWUqoRoFoAAgwXquLKLAsZVk2Gc8CIBYoKApVCeuy8/mCa418oJRSihIpSCcTCKOm1oq6Rk9oKTYyPPfGKxcoAozQwPWZbTvaJsfnKz3mamUstTyXrn1MGg+ODM6Njy8eOrJ5dDrNszuLcz8LX3774nxhLJEtLXM9+MiOYo+TZRlN1VLxuKKqkoRLC5VCG0llUTTFpLKYUKQXkF7Qx1ZTlCKWUipntVgauxyCgVfTEgNA9QJ1O7SMiMIxNp5GS75FTSMsy3AcW1peUOxx7tzdGfBH3zzx4SNf3GW16NXwJFm+oPN44qVHZoYGR+aJ3mTq3twsijmMETJYsLWSZlaaWjfUNVWYTHqWZW72YCiNhEOSrCSzQmeJuqExtxJn0zl0dUIXTbA2M+J4s3dy8mYpoinqSpopd5pc9mhmmWEQHOxJewq0t64YwjE2ncGzU9OZdEYQbLfikKDjg4FofWPpjt1d6vx5ceY4V7lF13iwcPifrfycq3WbtXljeXkhQghhRMVV8Z2FDGm+8MFIQ1MlwzBrSSqVJWXZv5hIUUnBI3M6ACh3qzM+PpFiEICnABHGNjURwHmLkGTV7xfdpdUVbgUANAqhGBuOMRWFqkGnJbI4trI0MTKRt4q8vQd8K96JxY7mQmX4uHTtWX3H/YbuJ5XgIMTmrVufqDaFjdErOBtklRjEZ5Trz1El2bzjYGNLxcVzI4qs3JJ2KpkO+aZnAzyDQSNAKJIU1Fojbe/MOixaTaVucVlLiyLOZ0+KRMdHwnpXZ2MlYRgKAJOLXCqLa0rl0gJN0ZB3Xp64fj6ZTFNKKaXptHjitcstTYUm/wnp2nNCx8NQvX92OphcHGU861h3m2XdA3aDKo++Kt54QR57nWqSvutR1lzYu6srkxHD4fitFvXokHdhNhhJMgiB3aw2lMnJDB6eE/rHdQJH6msdg8Orkqzl0zxEKYyNBWK4dn2b2aTTKEAsxYRjTIlD9bgUoHQmyI9e75/3ThNCKaHeST/D4s5qTRo+zjUeUUp6X3u1741XL6qqwrrqEcMx9nJd+wOGzd8w9Hydr92jLI+kfvufUu/+Vx3ES8pcQX80L9boqnjy1ROLAVFSAAEpsmsGPaktlYlC0yKqLlUqa8quD0awytI8owhgYT585dJKfXtHdYkGgFSCF8Pcb85YFA3Vl8lGPRkYl/rOvhOPxQmlkXBiQ3cTCV4HJRMX6t9585rDYfnaN4/Zi0pIdvV2ZcfwAEj2vidha6D0y5nYSvbyM0Y9m05nAWg6JZ785xOxwFAwissL1WKn1lotIwCOg562nMNMt3diha8dn1jKO38MgACwmFWe+btTBRWbNrayGABRCEUZhIBjaVmhdmx7eiWGL5673nf+IgC2O82Xzo/El3yYKlQVN/Q07NrbpTfoGXOJPPkWyURvt9xYTtf5iHH3n0dtO1aF5lxweGZizmY3Uwojg2PeqydH51hNQzu6xIZyOZHBEz7+/Wv6ty4bXTZl2+bS4Vnz3EyUUkBrxR1FQOd9S/sObCyz+871JbMiBkCqBuks47JrkownfXwkpjI5r91d2dRaa3eYbWyK+i4YjTpXay/meIQZJFiV+XNa1Mu66oDT31SeYOIEncdOdL63WIvH2nagqqY0HF597YXnL12Zn1wUCEUrcaajRi4vUpYj7PVJvaTiA1vU/Xfv/8WLof4rc0BZBPgm0HxEVAncc7g86hsbnecoIISgo0YSeMpgOhPgUhk2kciS9JjNUdTa0ag329TlIWXunBYep9kIW9jE6B1MQYPsPSXPnAYpDapIs1E1NC5PnMzdeBblYsYt37CVNU57F47/8hfX+oaGpzlVQyymjRWyy6oNTevmlrlklilyKF9/tDTJ9fzwr97OZQiC20AhH/XjqczO/VvXl3v7BrKrSVbVIBzH9aVqY4UiK2gxzCUyOLiUJqlJrLOX1DRydo/su0KC1xT/Va5kPeOoRHon41kPqqjMnFamTymTJ6WJE2poGJvc+p4/YUs3DVyfOPniL0euD/ZN8JKCMYUCO2mvkaqKVa+fn/TxPEcf3Jk9fP+h//X0zLW+eQwcAJMHuuFWqz6TEVXK33vfdpoYuDqOVA0TgkQJEQImPWEYWE0xqSyzFMqIob7VSNRS2uHqPMya3Vhn5sq3YHMxIMC8iStu5+v2cVV3cVXbhfqDfNuDbMsDEcX+7m9Pv/PyC1f6ff3jelXFCCGbmdzTm+ZYGPDy4wtCTkbrGpX/+ETdjcX6p//2rJJDACwCBvKMorXmKCFkZibY0NG1o9uwMD0zv8xoBOVkVGDXGioUs4FIMo6nMMvQiXkc8s+FF0fSEjClW4zNh1h7JWZYdDPrwYjlkc5O9O4c4/SF5f4r19997aWLp9/vG8jOBjlCEQA4LMqOLtFlIf4Ie2VMn8hit139958312955Ac/vOSdiCDgELAAGADnhw0UgFAgADIFuaza8twz9/KRV77/N+GBKZ5QKC9U2uukxWWurlTpnxCaKhSvn/OHOaNerfbQljpTcUVleU1jaWWV0epkOAEhrCpyLp1YDvhmJ6ciAe/8wsrUIgqssKqKASjC4DBrW9rEIqcWXmXOD+mjCdZi0L5+v3z/o/c+/SL52d+e1mQGgEOQ72vcBprXk0JBAazs3d/09I+2D519/kc/j3t9PABlWVpo01qqZLdTjafw2LywuMwqGkYABh1x2YjLBmYTYzFzZiOHMJZEJZGSkxk1nqDhGE5lsaqhfAPWYVU9LqW6RPUUqPNL3MQCP7/MGwTy4F7lySd3nxos/9a3X5IygIAD4BAweaB5MaG1hh4FIEDJwnwoljZ8/gu95cahUa8cT7MaQZoGboe2tS2XFfGmxtxqihUlLKlIUVEijZeiaCkCM4tkcFIdmlLGZrW5ACyGcDTBqARTQPlU12XVjm5NdzXIkQRjNZK+cf1skMeY3rND/ubXtg6Fur717eOphJLXUF5G+U7RnVMRBDeTbaCEjI0vEM556PCGugKffykdjjOSglcTzGKIY1lqNlKjnhh0pNYjKSpIKmAEbdVyR620FGXNem1bR1YjEEvhYqe6d2NGI9SgI63VUmWxijFwLMwEucsj+sUQ77SoD+yWvvx490Sk7bs/OBFYSKCbK86u0Yk+2h9Fd0xxiEYGh+bjku2Rx46sK50MLcUXQ1xORpEEE0symRwCAJOe7Nkg6gRaW6K0VMmROMNgGoywGsFuu5oSGRaD3Uwq3KrJQNfXy4EIG4ywK3G2f1zvD3OrScZpI19/QPnjrx4eW+n69ndenZuO3EIJN0fR6GPHN/kTN6sVVdGGhuZnfcquQwf3bsryNLQcISkRp3OMP8zFUoyiwsSCwHO0okh1WrSshGUNrW/MmfVUlFGJSz26PW0QqN1MRAn5w6xOR254hVQWJ7OY52h3s/Ktx4x3HTh2ZrTsP/zp88v+JAJ2zTRv0fnJcyZ053yM0OnpwLWhcEld99FDTe3lIaREV5M4K+GcjGMpJhRjowlmIcRFk6ysIgSowEbK3Uoyw7jtGsbIF2bjaWY1yYwtCIEVLpNjWExbKuUv3s0+8ZWtlordT/1y/q+fejOxKq2hZO8wzT80C81LkwAQCiqAAqAiIFhH7rtn81/85WFD6v3+D069/E7u0rA+nmHWGuAUIcqxFCMw6KhRR9Mi4lgqKyiVxRpB+QSUY6HWI9+7Uzq4u9zZ9si/vJf93ndfjK2KVGMAmDWNcwhQvnv3KYe2eaAaBRVABSCAlcbm0s89vL23W+fi54LzMx9eWxkcExeWUTyNMiJSVEQoIhQBzVsPZRmq56nJQAoctKmKW99m7GgvZ62NIz7byy8PvfPOVSlL0W2ILAIWgPms0+W8ZyUAKgUNQMmDFnRMRZWrq7Niz46qbd0OBsWigSnf9Gw4nIjFcomUKuY0QoFnkcnIOuy8w2EoLStyVzWYbOULy8ybb81cuDI3MbqUiIuUoLWFzmscr6Wd6PfH8uh3N7/Q352P0TVqNQCNgnKTWgAKigxyWZH77nu3HD7a09ZeZtBFGXERxBWqZoFqCAsg2Ki+WGHKl5aUM6eHXj7+wcUrw5SCgARK84DyEJlbcfLj9jR8PNDfJxUAyBq12pol5N8TAoSCqhMEm8NYUOhwux0ms8GgF1gW50Qlm81FovHl5Wgsmkols4QifFslTH6tAfCdXv0PbOZBn2I70W15AdA7geaf6c1uBbnz+puBY83lods48hCZNQrxmnT+H1s2/i8KIaD1nFYUrwAAAABJRU5ErkJggg=="

# --------------------------------------------------------------------------
#  Device types : ชื่อที่แสดงใน Combobox -> (netmiko device_type, vendor)
# --------------------------------------------------------------------------
DEVICE_TYPES = {
    "Cisco IOS": ("cisco_ios", "cisco"),
    "Cisco IOS-XE": ("cisco_xe", "cisco"),
    "MikroTik RouterOS": ("mikrotik_routeros", "mikrotik"),
}

# --------------------------------------------------------------------------
#  Validation helpers
# --------------------------------------------------------------------------
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$")
IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z\-]*\s?\d+(/\d+)*(\.\d+)?$")
VLAN_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{0,62}$")


def v_ip(value, label="IP Address"):
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        raise ValueError(f"{label} ไม่ถูกต้อง: '{value}'")


def v_mask(value):
    """รับ 255.255.255.0 หรือ /24 หรือ 24 -> คืน (dotted, prefixlen)"""
    raw = value.strip().lstrip("/")
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{raw}")
    except ValueError:
        raise ValueError(f"Subnet Mask ไม่ถูกต้อง: '{value}'")
    return str(net.netmask), net.prefixlen


def v_vlan_id(value):
    if not value.strip().isdigit() or not 1 <= int(value) <= 4094:
        raise ValueError("VLAN ID ต้องเป็นตัวเลข 1 - 4094")
    return int(value)


def v_interfaces(value):
    """รองรับหลายพอร์ตคั่นด้วย comma เช่น Gi0/1, Gi0/2"""
    items = [i.strip() for i in value.split(",") if i.strip()]
    if not items:
        raise ValueError("กรุณาระบุ Interface")
    for i in items:
        if not IFACE_RE.match(i):
            raise ValueError(f"ชื่อ Interface ไม่ถูกต้อง: '{i}'")
    return items


# --------------------------------------------------------------------------
#  Show commands
# --------------------------------------------------------------------------
SHOW_COMMANDS = {
    "show version": {"cisco": "show version", "mikrotik": "/system resource print"},
    "show interfaces": {"cisco": "show interfaces", "mikrotik": "/interface print detail"},
    "show ip interface brief": {"cisco": "show ip interface brief", "mikrotik": "/ip address print"},
    "show ip route": {"cisco": "show ip route", "mikrotik": "/ip route print"},
    "show vlan brief": {"cisco": "show vlan brief", "mikrotik": "/interface vlan print"},
    "show running-config": {"cisco": "show running-config", "mikrotik": "/export"},
}


# --------------------------------------------------------------------------
#  Action definitions
#  แต่ละ builder รับ (values: dict, vendor: str) -> list[str]  (คำสั่ง CLI)
#  ถ้าข้อมูลผิดจะ raise ValueError พร้อมข้อความ (Data Validation)
# --------------------------------------------------------------------------
def _no_mikrotik(vendor):
    if vendor == "mikrotik":
        raise ValueError("Action นี้ยังไม่รองรับกับ MikroTik RouterOS")


def build_create_vlan(v, vendor):
    _no_mikrotik(vendor)
    vid = v_vlan_id(v["vlan_id"])
    name = v["vlan_name"].strip()
    if not VLAN_NAME_RE.match(name):
        raise ValueError("VLAN Name ใช้ได้เฉพาะ A-Z a-z 0-9 _ - (ไม่เกิน 32 ตัวอักษร ห้ามเว้นวรรค)")
    return [f"vlan {vid}", f"name {name}"]


def build_delete_vlan(v, vendor):
    _no_mikrotik(vendor)
    return [f"no vlan {v_vlan_id(v['vlan_id'])}"]


def build_access_port(v, vendor):
    _no_mikrotik(vendor)
    vid = v_vlan_id(v["vlan_id"])
    cmds = []
    for i in v_interfaces(v["interface"]):
        cmds += [f"interface {i}", "switchport mode access", f"switchport access vlan {vid}"]
    return cmds


def build_interface_ip(v, vendor):
    ip = v_ip(v["ip"])
    mask, prefix = v_mask(v["mask"])
    ifaces = v_interfaces(v["interface"])
    if len(ifaces) != 1:
        raise ValueError("การตั้งค่า IP ทำได้ครั้งละ 1 Interface")
    if vendor == "mikrotik":
        return [f"/ip address add address={ip}/{prefix} interface={ifaces[0]}"]
    return [f"interface {ifaces[0]}", f"ip address {ip} {mask}"]


def build_shutdown(v, vendor):
    ifaces = v_interfaces(v["interface"])
    down = v["state"] == "shutdown"
    cmds = []
    for i in ifaces:
        if vendor == "mikrotik":
            cmds.append(f"/interface {'disable' if down else 'enable'} {i}")
        else:
            cmds += [f"interface {i}", "shutdown" if down else "no shutdown"]
    return cmds


def build_hostname(v, vendor):
    name = v["hostname"].strip()
    if not HOSTNAME_RE.match(name):
        raise ValueError("Hostname ใช้ได้เฉพาะ A-Z a-z 0-9 - (ห้ามเว้นวรรค)")
    if vendor == "mikrotik":
        return [f"/system identity set name={name}"]
    return [f"hostname {name}"]


def build_description(v, vendor):
    desc = v["description"].strip()
    if not desc or len(desc) > 200:
        raise ValueError("Description ต้องไม่ว่าง และไม่เกิน 200 ตัวอักษร")
    cmds = []
    for i in v_interfaces(v["interface"]):
        if vendor == "mikrotik":
            cmds.append(f'/interface set {i} comment="{desc.replace(chr(34), chr(39))}"')
        else:
            cmds += [f"interface {i}", f"description {desc}"]
    return cmds


def build_static_route(v, vendor):
    net = v_ip(v["network"], "Network")
    mask, prefix = v_mask(v["mask"])
    nh = v_ip(v["next_hop"], "Next Hop")
    try:
        ipaddress.IPv4Network(f"{net}/{prefix}", strict=True)
    except ValueError:
        raise ValueError(f"Network {net} ไม่ตรงกับ Subnet Mask {mask}")
    if vendor == "mikrotik":
        return [f"/ip route add dst-address={net}/{prefix} gateway={nh}"]
    return [f"ip route {net} {mask} {nh}"]


def build_show(v, vendor):
    return [SHOW_COMMANDS[v["command"]][vendor]]


# field = (key, label, kind, default / values, hint)
IFACE_HINT = "เช่น Gi0/1, Gi0/2"
ACTIONS = {
    "Create VLAN": dict(
        fields=[("vlan_id", "VLAN ID", "entry", "", ""),
                ("vlan_name", "VLAN Name", "entry", "", "")],
        build=build_create_vlan, show=False),
    "Delete VLAN": dict(
        fields=[("vlan_id", "VLAN ID", "entry", "", "")],
        build=build_delete_vlan, show=False),
    "Assign Access Port to VLAN": dict(
        fields=[("interface", "Interface", "entry", "", IFACE_HINT),
                ("vlan_id", "VLAN ID", "entry", "", "")],
        build=build_access_port, show=False),
    "Configure Interface IP": dict(
        fields=[("interface", "Interface", "entry", "", "เช่น Gi0/0"),
                ("ip", "IP Address", "entry", "", ""),
                ("mask", "Subnet Mask", "entry", "255.255.255.0", "")],
        build=build_interface_ip, show=False),
    "Shutdown / No Shutdown": dict(
        fields=[("interface", "Interface", "entry", "", IFACE_HINT),
                ("state", "State", "combo", ["shutdown", "no shutdown"], "")],
        build=build_shutdown, show=False),
    "Set Hostname": dict(
        fields=[("hostname", "Hostname", "entry", "", "")],
        build=build_hostname, show=False),
    "Set Interface Description": dict(
        fields=[("interface", "Interface", "entry", "", IFACE_HINT),
                ("description", "Description", "entry", "", "")],
        build=build_description, show=False),
    "Static Route": dict(
        fields=[("network", "Network", "entry", "", ""),
                ("mask", "Subnet Mask", "entry", "255.255.255.0", ""),
                ("next_hop", "Next Hop", "entry", "", "")],
        build=build_static_route, show=False),
    "Show Command": dict(
        fields=[("command", "Command", "combo", list(SHOW_COMMANDS), "")],
        build=build_show, show=True),
}

# ข้อความ error จากอุปกรณ์
CISCO_ERR_RE = re.compile(r"^\s*%\s.*$|Command rejected.*", re.MULTILINE)
MIKROTIK_ERR_RE = re.compile(
    r"^.*(failure:|bad command name|syntax error|expected end of command|no such item|invalid value).*$",
    re.MULTILINE | re.IGNORECASE,
)


# --------------------------------------------------------------------------
#  Database (SQLite) : ADMIN / DEVICE / COMMAND_TEMPLATE / CONFIG_LOG
#  โครงสร้างตาม Data Dictionary ในรายงาน (ตารางที่ 1-4)
# --------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "ndcs.db")
KEY_PATH = os.path.join(BASE_DIR, "ndcs.key")

TEMPLATE_SYNTAX = {
    "Create VLAN": ("vlan {vlan_id}\nname {vlan_name}", "Cisco"),
    "Delete VLAN": ("no vlan {vlan_id}", "Cisco"),
    "Assign Access Port to VLAN": ("interface {interface}\nswitchport mode access\nswitchport access vlan {vlan_id}", "Cisco"),
    "Configure Interface IP": ("interface {interface}\nip address {ip} {mask}", "Cisco, MikroTik"),
    "Shutdown / No Shutdown": ("interface {interface}\n{state}", "Cisco, MikroTik"),
    "Set Hostname": ("hostname {hostname}", "Cisco, MikroTik"),
    "Set Interface Description": ("interface {interface}\ndescription {description}", "Cisco, MikroTik"),
    "Static Route": ("ip route {network} {mask} {next_hop}", "Cisco, MikroTik"),
    "Show Command": ("{command}", "Cisco, MikroTik"),
}


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex() + "$" + dk.hex()


def check_password(password, stored):
    salt_hex, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


class Database:
    """ทุกเมธอดเปิด/ปิด connection เอง จึงเรียกจาก thread ได้อย่างปลอดภัย"""

    def __init__(self, path=DB_PATH, key_path=KEY_PATH):
        self.path = path
        if os.path.exists(key_path):
            key = open(key_path, "rb").read()
        else:
            key = Fernet.generate_key()
            with open(key_path, "wb") as f:
                f.write(key)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        self.fernet = Fernet(key)
        with self._conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS ADMIN(
                admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username VARCHAR(50) UNIQUE NOT NULL,
                password VARCHAR(255) NOT NULL,
                admin_name VARCHAR(100) NOT NULL);
            CREATE TABLE IF NOT EXISTS DEVICE(
                device_id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname VARCHAR(100),
                ip_address VARCHAR(15),
                device_type VARCHAR(50),
                ssh_password VARCHAR(255));
            CREATE TABLE IF NOT EXISTS COMMAND_TEMPLATE(
                template_id INTEGER PRIMARY KEY AUTOINCREMENT,
                template_name VARCHAR(100) UNIQUE,
                command_syntax TEXT,
                device_type VARCHAR(50));
            CREATE TABLE IF NOT EXISTS CONFIG_LOG(
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id INT REFERENCES ADMIN(admin_id),
                device_id INT REFERENCES DEVICE(device_id),
                template_id INT REFERENCES COMMAND_TEMPLATE(template_id),
                action_time DATETIME,
                status VARCHAR(20),
                cli_output TEXT);
            """)
            for name, (syntax, dtype) in TEMPLATE_SYNTAX.items():
                c.execute("INSERT OR IGNORE INTO COMMAND_TEMPLATE(template_name,command_syntax,device_type)"
                          " VALUES(?,?,?)", (name, syntax, dtype))

    def _conn(self):
        return _Conn(self.path)

    # ---- ADMIN
    def has_admin(self):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM ADMIN").fetchone()[0] > 0

    def create_admin(self, username, password, name):
        with self._conn() as c:
            c.execute("INSERT INTO ADMIN(username,password,admin_name) VALUES(?,?,?)",
                      (username, hash_password(password), name))

    def login(self, username, password):
        with self._conn() as c:
            row = c.execute("SELECT admin_id,password,admin_name FROM ADMIN WHERE username=?",
                            (username,)).fetchone()
        if row and check_password(password, row[1]):
            return {"admin_id": row[0], "name": row[2], "username": username}
        return None

    # ---- DEVICE (ssh_password เข้ารหัสด้วย Fernet)
    def upsert_device(self, hostname, ip, device_type, ssh_password):
        enc = self.fernet.encrypt(ssh_password.encode()).decode()
        with self._conn() as c:
            row = c.execute("SELECT device_id FROM DEVICE WHERE ip_address=?", (ip,)).fetchone()
            if row:
                c.execute("UPDATE DEVICE SET hostname=?,device_type=?,ssh_password=? WHERE device_id=?",
                          (hostname, device_type, enc, row[0]))
                return row[0]
            return c.execute("INSERT INTO DEVICE(hostname,ip_address,device_type,ssh_password) VALUES(?,?,?,?)",
                             (hostname, ip, device_type, enc)).lastrowid

    # ---- COMMAND_TEMPLATE / CONFIG_LOG
    def template_id(self, name):
        with self._conn() as c:
            row = c.execute("SELECT template_id FROM COMMAND_TEMPLATE WHERE template_name=?", (name,)).fetchone()
        return row[0] if row else None

    def add_log(self, admin_id, device_id, template_id, status, cli_output):
        with self._conn() as c:
            c.execute("INSERT INTO CONFIG_LOG(admin_id,device_id,template_id,action_time,status,cli_output)"
                      " VALUES(?,?,?,?,?,?)",
                      (admin_id, device_id, template_id,
                       datetime.now().strftime("%Y-%m-%d %H:%M:%S"), status, cli_output))

    def get_logs(self, limit=300):
        with self._conn() as c:
            return c.execute("""
                SELECT l.action_time, a.admin_name, d.hostname, d.ip_address, t.template_name,
                       l.status, l.cli_output
                FROM CONFIG_LOG l
                LEFT JOIN ADMIN a ON a.admin_id = l.admin_id
                LEFT JOIN DEVICE d ON d.device_id = l.device_id
                LEFT JOIN COMMAND_TEMPLATE t ON t.template_id = l.template_id
                ORDER BY l.log_id DESC LIMIT ?""", (limit,)).fetchall()


class _Conn:
    """context manager : commit แล้วปิด connection ทุกครั้ง"""

    def __init__(self, path):
        self.c = sqlite3.connect(path, timeout=10)

    def __enter__(self):
        return self.c

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.c.commit()
        self.c.close()


# --------------------------------------------------------------------------
#  Small flat button (สีแสดงผลตรงกันทุก OS)
# --------------------------------------------------------------------------
class FlatButton(tk.Label):
    def __init__(self, master, text, command, bg, fg="white",
                 font=FONT, padx=16, pady=4, disabled_bg=GREY_DISABLED, **kw):
        super().__init__(master, text=text, bg=bg, fg=fg, font=font,
                         padx=padx, pady=pady, cursor="hand2",
                         highlightthickness=1, highlightbackground="#8a8a8a", **kw)
        self._cmd, self._bg, self._dbg, self._enabled = command, bg, disabled_bg, True
        self.bind("<Button-1>", self._click)
        self.bind("<Enter>", lambda e: self._enabled and self.config(highlightbackground="#000000"))
        self.bind("<Leave>", lambda e: self.config(highlightbackground="#8a8a8a"))

    def _click(self, _e):
        if self._enabled and self._cmd:
            self._cmd()

    def set_enabled(self, enabled):
        self._enabled = enabled
        self.config(bg=self._bg if enabled else self._dbg,
                    cursor="hand2" if enabled else "arrow")


def make_panel(master, title=None):
    """กรอบสีขาวมีขอบเทา + หัวข้อตัวหนา (แบบเดียวกับ Mockup)"""
    outer = tk.Frame(master, bg=PANEL_BG, highlightthickness=1,
                     highlightbackground=PANEL_BORDER)
    if title:
        tk.Label(outer, text=title, bg=PANEL_BG, font=FONT_BOLD,
                 anchor="w", padx=10, pady=4).pack(fill="x")
        tk.Frame(outer, bg=PANEL_BORDER, height=1).pack(fill="x")
    return outer


# --------------------------------------------------------------------------
#  Login dialog (ADMIN)
# --------------------------------------------------------------------------
class LoginDialog(tk.Toplevel):
    def __init__(self, root, db):
        super().__init__(root)
        self.db, self.result = db, None
        self.register_mode = not db.has_admin()          # ครั้งแรก -> สร้างบัญชีผู้ดูแลระบบ
        self.title("NDCS - Login")
        self.configure(bg=PAGE_BG)
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        head = tk.Frame(self, bg=NAVY)
        head.pack(fill="x")
        self._logo = tk.PhotoImage(data=LOGO_B64)
        tk.Label(head, image=self._logo, bg=NAVY).pack(side="left", padx=10, pady=8)
        tk.Label(head, text="Network Device Configurator System", fg="white", bg=NAVY,
                 font=("Times New Roman", 14, "underline")).pack(side="left", padx=4)

        box = make_panel(self)
        box.pack(padx=16, pady=16)
        self.form = tk.Frame(box, bg=PANEL_BG)
        self.form.pack(padx=20, pady=14)
        self.v_user, self.v_pass = tk.StringVar(), tk.StringVar()
        self.v_name, self.v_pass2 = tk.StringVar(), tk.StringVar()
        self.lbl_title = tk.Label(self.form, bg=PANEL_BG, font=FONT_BOLD)
        self.lbl_title.grid(row=0, column=0, columnspan=2, pady=(0, 8))
        self.rows = {}
        for r, (key, text, var, show) in enumerate([
                ("name", "Name :", self.v_name, ""), ("user", "Username :", self.v_user, ""),
                ("pass", "Password :", self.v_pass, "*"), ("pass2", "Confirm :", self.v_pass2, "*")], start=1):
            lbl = tk.Label(self.form, text=text, bg=PANEL_BG, font=FONT_TITLE, anchor="e")
            ent = tk.Entry(self.form, textvariable=var, font=FONT, relief="solid", bd=1, show=show, width=24)
            lbl.grid(row=r, column=0, sticky="e", padx=(0, 8), pady=4)
            ent.grid(row=r, column=1, pady=4, ipady=2)
            self.rows[key] = (lbl, ent)
        self.btn_ok = FlatButton(self.form, "", self.submit, bg=NAVY, font=FONT_TITLE)
        self.btn_ok.grid(row=5, column=0, columnspan=2, pady=(10, 4))
        self.lbl_switch = tk.Label(self.form, bg=PANEL_BG, fg="#0645ad", cursor="hand2",
                                   font=("Times New Roman", 11, "underline"))
        self.lbl_switch.grid(row=6, column=0, columnspan=2)
        self.lbl_switch.bind("<Button-1>", lambda e: self._toggle())
        self.bind("<Return>", lambda e: self.submit())
        self._layout()
        self.transient(root)
        self.grab_set()
        self.rows["user"][1].focus_set()

    def _layout(self):
        reg = self.register_mode
        self.lbl_title.config(text="Create Administrator Account" if reg else "Administrator Login")
        for key in ("name", "pass2"):
            for w in self.rows[key]:
                w.grid() if reg else w.grid_remove()
        self.btn_ok.config(text="Create Account" if reg else "Login")
        has = self.db.has_admin()
        self.lbl_switch.config(text=("Back to Login" if reg else "Create new account") if has else "")

    def _toggle(self):
        if self.db.has_admin() or self.register_mode:
            self.register_mode = not self.register_mode
            self._layout()

    def submit(self):
        user, pwd = self.v_user.get().strip(), self.v_pass.get()
        try:
            if self.register_mode:
                name = self.v_name.get().strip()
                if not name or not re.match(r"^[A-Za-z0-9_.\-]{3,50}$", user):
                    raise ValueError("กรุณากรอกชื่อ และ Username (3-50 ตัวอักษร A-Z a-z 0-9 _ . -)")
                if len(pwd) < 6:
                    raise ValueError("Password ต้องมีอย่างน้อย 6 ตัวอักษร")
                if pwd != self.v_pass2.get():
                    raise ValueError("Password และ Confirm ไม่ตรงกัน")
                try:
                    self.db.create_admin(user, pwd, name)
                except sqlite3.IntegrityError:
                    raise ValueError("Username นี้ถูกใช้แล้ว")
            admin = self.db.login(user, pwd)
            if not admin:
                raise ValueError("Username หรือ Password ไม่ถูกต้อง")
        except ValueError as e:
            return messagebox.showerror("NDCS - Login", str(e), parent=self)
        self.result = admin
        self.destroy()


# --------------------------------------------------------------------------
#  History window (CONFIG_LOG)
# --------------------------------------------------------------------------
class HistoryWindow(tk.Toplevel):
    COLS = [("time", "Time", 140), ("admin", "Admin", 120), ("device", "Device", 170),
            ("action", "Action", 190), ("status", "Status", 70)]

    def __init__(self, root, db):
        super().__init__(root)
        self.db = db
        self.title("NDCS - Config History")
        self.geometry("900x560")
        self.configure(bg=PAGE_BG)
        self.tree = ttk.Treeview(self, columns=[c[0] for c in self.COLS], show="headings", height=12)
        for key, text, w in self.COLS:
            self.tree.heading(key, text=text)
            self.tree.column(key, width=w, anchor="w")
        self.tree.tag_configure("Fail", foreground=RED)
        self.tree.pack(fill="x", padx=12, pady=(12, 6))
        self.tree.bind("<<TreeviewSelect>>", self._show)
        self.out = tk.Text(self, bg="black", fg="white", font=FONT_MONO, height=12,
                           relief="flat", padx=10, pady=8, state="disabled")
        self.out.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        FlatButton(self, "Refresh", self.refresh, bg=NAVY).pack(anchor="e", padx=12, pady=(0, 10))
        self.rows = []
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self.rows = self.db.get_logs()
        for i, (t, admin, host, ip, action, status, _out) in enumerate(self.rows):
            dev = f"{host} ({ip})" if host else (ip or "-")
            self.tree.insert("", "end", iid=str(i), values=(t, admin or "-", dev, action or "-", status),
                             tags=(status,))

    def _show(self, _e):
        sel = self.tree.selection()
        if not sel:
            return
        self.out.config(state="normal")
        self.out.delete("1.0", "end")
        self.out.insert("end", self.rows[int(sel[0])][6] or "")
        self.out.config(state="disabled")


# --------------------------------------------------------------------------
#  Main window
# --------------------------------------------------------------------------
class NDCSWindow:
    registry = []   # ทุกหน้าต่างที่เปิดอยู่ (ใช้ตัดการเชื่อมต่อตอนปิดโปรแกรม)
    counter = 0

    def __init__(self, root, top, db, admin):
        self.root, self.top = root, top
        self.db, self.admin = db, admin
        self.device_id = None
        NDCSWindow.counter += 1
        self.number = NDCSWindow.counter
        NDCSWindow.registry.append(self)

        self.conn = None            # Netmiko session
        self.vendor = "cisco"
        self.busy = False
        self.alive = True
        self.q = queue.Queue()
        self.action_vars = {}       # key -> tk.StringVar ของ Config Area

        title = "Network Device Configurator System (NDCS)"
        top.title(title if self.number == 1 else f"{title} - Window {self.number}")
        top.geometry("1180x720+%d+%d" % (40 + 30 * (self.number - 1), 30 + 30 * (self.number - 1)))
        top.minsize(1000, 660)
        top.configure(bg=PAGE_BG)
        top.protocol("WM_DELETE_WINDOW", self.on_close)

        self._setup_style()
        self._build_header()
        self._build_body()
        self._on_action_change()
        self._set_status("Offline")
        self._reset_log()
        self.top.after(80, self._poll)

    # ------------------------------------------------------------------ UI
    def _setup_style(self):
        st = ttk.Style(self.top)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TCombobox", fieldbackground="white", background="white",
                     arrowcolor=NAVY, bordercolor="#888888", padding=2)
        st.map("TCombobox", fieldbackground=[("readonly", "white")],
               foreground=[("readonly", "black")])
        self.top.option_add("*TCombobox*Listbox.font", FONT)

    def _build_header(self):
        bar = tk.Frame(self.top, bg=NAVY, height=72)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        self._logo = tk.PhotoImage(data=LOGO_B64)
        tk.Label(bar, image=self._logo, bg=NAVY).pack(side="left", padx=(8, 8), pady=6)

        titles = tk.Frame(bar, bg=NAVY)
        titles.pack(side="left", pady=10)
        tk.Label(titles, text="Network Device Configurator System", fg="white", bg=NAVY,
                 font=("Times New Roman", 15, "underline")).pack(anchor="w")
        tk.Label(titles, text="NDCS", fg="white", bg=NAVY,
                 font=("Times New Roman", 10)).pack(anchor="w")

        FlatButton(bar, "+  New Window", self.new_window, bg="white", fg="black",
                   font=("Times New Roman", 14, "bold"), padx=14, pady=6
                   ).pack(side="right", padx=(8, 20))
        FlatButton(bar, "History", lambda: HistoryWindow(self.root, self.db), bg="white", fg="black",
                   font=("Times New Roman", 12), padx=10, pady=6).pack(side="right", padx=8)
        tk.Label(bar, text=f"Admin : {self.admin['name']}", fg="white", bg=NAVY,
                 font=("Times New Roman", 11)).pack(side="right", padx=8)

    def _build_body(self):
        body = tk.Frame(self.top, bg=PAGE_BG)
        body.pack(fill="both", expand=True, padx=14, pady=14)
        body.columnconfigure(0, weight=0, minsize=300)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # ---------------- ซ้าย : Connection + ปุ่ม + Status ----------------
        left = tk.Frame(body, bg=PAGE_BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)

        conn_panel = make_panel(left, "Connection")
        conn_panel.grid(row=0, column=0, sticky="nsew", pady=(0, 14))
        form = tk.Frame(conn_panel, bg=PANEL_BG)
        form.pack(fill="x", padx=10, pady=12)
        form.columnconfigure(1, weight=1)

        self.v_ip = tk.StringVar()
        self.v_port = tk.StringVar(value="22")
        self.v_user = tk.StringVar()
        self.v_pass = tk.StringVar()
        self.v_type = tk.StringVar(value="Cisco IOS")

        rows = [("Ip :", self.v_ip, None), ("Port :", self.v_port, None),
                ("User :", self.v_user, None), ("Pass :", self.v_pass, "*")]
        self.conn_widgets = []
        for r, (lbl, var, show) in enumerate(rows):
            tk.Label(form, text=lbl, bg=PANEL_BG, font=FONT_TITLE, anchor="e"
                     ).grid(row=r, column=0, sticky="e", padx=(0, 8), pady=5)
            e = tk.Entry(form, textvariable=var, font=FONT, relief="solid", bd=1, show=show or "")
            e.grid(row=r, column=1, sticky="ew", pady=5, ipady=2)
            self.conn_widgets.append(e)
        tk.Label(form, text="Type :", bg=PANEL_BG, font=FONT_TITLE, anchor="e"
                 ).grid(row=4, column=0, sticky="e", padx=(0, 8), pady=5)
        self.cb_type = ttk.Combobox(form, textvariable=self.v_type, state="readonly",
                                    values=list(DEVICE_TYPES), font=FONT)
        self.cb_type.grid(row=4, column=1, sticky="ew", pady=5)
        self.conn_widgets.append(self.cb_type)

        ctrl = make_panel(left)
        ctrl.grid(row=1, column=0, sticky="ew")
        btns = tk.Frame(ctrl, bg=PANEL_BG)
        btns.pack(fill="x", padx=16, pady=(22, 30))
        self.btn_connect = FlatButton(btns, "Connect", self.connect, bg=GREEN, font=FONT_TITLE)
        self.btn_connect.pack(side="left")
        self.btn_disconnect = FlatButton(btns, "Disconnect", self.disconnect, bg=RED, font=FONT)
        self.btn_disconnect.pack(side="right")

        status = tk.Frame(ctrl, bg=STATUS_BG)
        status.pack(fill="x", padx=16, pady=(0, 18))
        tk.Label(status, text="Status :", bg=STATUS_BG, font=FONT_TITLE).pack(side="left", padx=(8, 12), pady=3)
        self.lbl_dot = tk.Label(status, text="●", bg=STATUS_BG, font=("Arial", 11))
        self.lbl_dot.pack(side="left")
        self.lbl_status = tk.Label(status, text="Offline", bg=STATUS_BG, font=FONT_TITLE)
        self.lbl_status.pack(side="left", padx=(4, 0))

        # ---------------- ขวา : Config Area + Log ----------------
        right = tk.Frame(body, bg=PAGE_BG)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        cfg = make_panel(right, "Config Area")
        cfg.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        top_row = tk.Frame(cfg, bg=PANEL_BG)
        top_row.pack(fill="x", padx=14, pady=(12, 0))
        tk.Label(top_row, text="Select Action :", bg=PANEL_BG, font=FONT_TITLE
                 ).pack(side="left")
        self.v_action = tk.StringVar(value="Create VLAN")
        self.cb_action = ttk.Combobox(top_row, textvariable=self.v_action, state="readonly",
                                      values=list(ACTIONS), font=FONT, width=38)
        self.cb_action.pack(side="left", padx=10)
        self.cb_action.bind("<<ComboboxSelected>>", lambda e: self._on_action_change())

        self.params = tk.Frame(cfg, bg=PANEL_BG)
        self.params.pack(fill="x", padx=14, pady=(8, 0))
        self.btn_exec = FlatButton(cfg, "EXECUTE", self.execute, bg=GREY_BTN,
                                   font=FONT_TITLE, padx=14, pady=4)
        self.btn_exec.pack(pady=(10, 18))

        log_frame = tk.Frame(right, bg="black", highlightthickness=1,
                             highlightbackground=PANEL_BORDER)
        log_frame.grid(row=1, column=0, sticky="nsew")
        self.txt = tk.Text(log_frame, bg="black", fg="white", insertbackground="white",
                           font=FONT_MONO, wrap="word", relief="flat", padx=28, pady=24,
                           state="disabled", cursor="arrow")
        sb = ttk.Scrollbar(log_frame, command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)
        self.txt.tag_configure("ok", foreground="#6ee77a")
        self.txt.tag_configure("err", foreground="#ff6b6b")
        self.txt.tag_configure("indent", lmargin1=22, lmargin2=22)

        FlatButton(right, "Clear log", self.clear, bg=ORANGE, font=FONT, padx=14, pady=2
                   ).grid(row=2, column=0, sticky="e", pady=(8, 0))

    # --------------------------------------------------- Config Area form
    def _on_action_change(self):
        for w in self.params.winfo_children():
            w.destroy()
        self.action_vars.clear()
        spec = ACTIONS[self.v_action.get()]
        self.params.columnconfigure(1, weight=0)
        for r, (key, label, kind, default, hint) in enumerate(spec["fields"]):
            tk.Label(self.params, text=f"{label} :", bg=PANEL_BG, font=FONT_TITLE,
                     anchor="e", width=14).grid(row=r, column=0, sticky="e", padx=(0, 6), pady=4)
            var = tk.StringVar()
            if kind == "combo":
                var.set(default[0])
                ttk.Combobox(self.params, textvariable=var, state="readonly",
                             values=default, font=FONT, width=28).grid(row=r, column=1, sticky="w", pady=4)
            else:
                var.set(default)
                tk.Entry(self.params, textvariable=var, font=FONT, relief="solid", bd=1,
                         width=30).grid(row=r, column=1, sticky="w", pady=4, ipady=2)
            if hint:
                tk.Label(self.params, text=hint, bg=PANEL_BG, fg="#888888",
                         font=("Times New Roman", 10, "italic")).grid(row=r, column=2, sticky="w", padx=8)
            self.action_vars[key] = var

    # ------------------------------------------------------------- Log / Status
    def log(self, text, tag=None):
        """thread-safe : ส่งข้อความเข้า queue เพื่อให้ main thread เป็นคนเขียนลง Text"""
        self.q.put(("log", text, tag))

    def _call_main(self, fn, *args):
        self.q.put(("call", fn, args))

    def _append(self, text, tag=None):
        self.txt.config(state="normal")
        tags = (tag,) if tag else ()
        if text.startswith("   "):
            tags += ("indent",)
        self.txt.insert("end", text + "\n", tags)
        self.txt.see("end")
        self.txt.config(state="disabled")

    def _reset_log(self):
        self.txt.config(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.config(state="disabled")
        self._append("LOG TERMINAL (Console Output)")

    def _poll(self):
        if not self.alive:
            return
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "log":
                    self._append(item[1], item[2])
                else:
                    item[1](*item[2])
        except queue.Empty:
            pass
        self.top.after(80, self._poll)

    def _set_status(self, state):
        colors = {"Online": GREEN, "Offline": RED, "Connecting...": ORANGE}
        self.lbl_dot.config(fg=colors.get(state, RED))
        self.lbl_status.config(text=state)
        online = state == "Online"
        self.btn_connect.set_enabled(state == "Offline")
        self.btn_disconnect.set_enabled(online)
        self.btn_exec.set_enabled(online and not self.busy)
        for w in self.conn_widgets:
            if isinstance(w, ttk.Combobox):
                w.config(state="readonly" if state == "Offline" else "disabled")
            else:
                w.config(state="normal" if state == "Offline" else "disabled")

    # --------------------------------------------------------------- Buttons
    def new_window(self):
        """สร้างหน้าต่างโปรแกรมใหม่ (Instance ใหม่) เพื่อจัดการอุปกรณ์หลายเครื่องพร้อมกัน"""
        NDCSWindow(self.root, tk.Toplevel(self.root), self.db, self.admin)

    def clear(self):
        """ล้าง Log และรีเซ็ตช่องกรอกใน Config Area กลับสู่ค่าเริ่มต้น"""
        self._reset_log()
        self._on_action_change()

    def _error(self, msg):
        self.log(f"> Error: {msg}", "err")
        messagebox.showerror("NDCS - Error", msg, parent=self.top)

    # ---- Connect
    def connect(self):
        if self.busy:
            return
        host = self.v_ip.get().strip()
        user, pwd = self.v_user.get().strip(), self.v_pass.get()
        try:
            if not host or not (HOST_RE.match(host)):
                raise ValueError("IP / Hostname ไม่ถูกต้อง")
            if not self.v_port.get().strip().isdigit() or not 1 <= int(self.v_port.get()) <= 65535:
                raise ValueError("Port ต้องเป็นตัวเลข 1 - 65535")
            if not user:
                raise ValueError("กรุณากรอก User")
            if not pwd:
                raise ValueError("กรุณากรอก Password")
        except ValueError as e:
            return self._error(str(e))

        label = self.v_type.get()
        dtype, self.vendor = DEVICE_TYPES[label]
        port = int(self.v_port.get())
        params = dict(device_type=dtype, host=host, port=port, username=user,
                      password=pwd, secret=pwd, conn_timeout=10, auth_timeout=15,
                      banner_timeout=15, timeout=30)

        self.busy = True
        self._set_status("Connecting...")
        self.log(f"> Connecting to {host}...")

        def work():
            try:
                conn = ConnectHandler(**params)
                if self.vendor == "cisco" and not conn.check_enable_mode():
                    conn.enable()
                self.log(f"> Login successful ({label}).", "ok")
                try:
                    hostname = conn.find_prompt().strip().strip("#>[]") or host
                    self.device_id = self.db.upsert_device(hostname, host, label, pwd)
                except Exception as db_err:  # noqa: BLE001 - DB ผิดพลาดไม่ควรทำให้ connect ล้ม
                    self.device_id = None
                    self.log(f"> Warning: บันทึกข้อมูลอุปกรณ์ลงฐานข้อมูลไม่สำเร็จ ({db_err})", "err")
                self._call_main(self._connected, conn)
            except NetmikoTimeoutException:
                self._fail_connect(f"Timeout - ไม่สามารถเชื่อมต่อ {host}:{port} ได้")
            except NetmikoAuthenticationException:
                self._fail_connect("Authentication Failed - User/Password ไม่ถูกต้อง")
            except Exception as e:  # noqa: BLE001
                self._fail_connect(str(e).strip().splitlines()[0] if str(e).strip() else repr(e))

        threading.Thread(target=work, daemon=True).start()

    def _fail_connect(self, msg):
        self.log(f"> Connection failed: {msg}", "err")
        self._call_main(self._connect_failed, msg)

    def _connect_failed(self, msg):
        self.busy = False
        self._set_status("Offline")
        messagebox.showerror("NDCS - Connection failed", msg, parent=self.top)

    def _connected(self, conn):
        self.conn, self.busy = conn, False
        self._set_status("Online")

    # ---- Disconnect
    def disconnect(self):
        if self.conn is None:
            self.log("> No active connection found", "err")
            return messagebox.showwarning("NDCS", "No active connection found", parent=self.top)
        conn, self.conn = self.conn, None
        host = self.v_ip.get().strip()

        def work():
            try:
                conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self.log(f"> Disconnected from {host}.")
            self._call_main(self._set_status, "Offline")

        threading.Thread(target=work, daemon=True).start()

    # ---- Execute
    def execute(self):
        if self.busy:
            return
        if self.conn is None:
            return self._error("ยังไม่ได้เชื่อมต่ออุปกรณ์ กรุณากด Connect ก่อน")

        spec = ACTIONS[self.v_action.get()]
        values = {k: v.get() for k, v in self.action_vars.items()}
        try:                                        # Data Validation + Command Generation
            cmds = spec["build"](values, self.vendor)
        except ValueError as e:
            return self._error(str(e))

        conn, vendor, is_show = self.conn, self.vendor, spec["show"]
        self.busy = True
        self.btn_exec.set_enabled(False)

        action_name, dev_id = self.v_action.get(), self.device_id

        def work():
            status, record = "Success", ""
            try:
                if not conn.is_alive():
                    raise ConnectionError("Session หลุด กรุณา Connect ใหม่")
                if is_show:
                    self.log(f"> Sending command: {cmds[0]}")
                    out = conn.send_command(cmds[0], read_timeout=60)
                    self.log(out.strip() or "(no output)")
                    self.log("> Done.", "ok")
                    record = f"{cmds[0]}\n{out}"
                else:
                    if vendor == "cisco":
                        self.log("> Entering configuration mode...")
                    self.log("> Sending commands:")
                    for c in cmds:
                        self.log(f"   {c}")
                    self.log("> Applying configuration...")
                    out = conn.send_config_set(cmds, cmd_verify=False, read_timeout=60)
                    record = "\n".join(cmds) + "\n--- device output ---\n" + out
                    err_re = CISCO_ERR_RE if vendor == "cisco" else MIKROTIK_ERR_RE
                    errors = [m.group(0).strip() for m in err_re.finditer(out)]
                    if errors:
                        status = "Fail"
                        for line in errors:
                            self.log(f"   {line}", "err")
                        self.log("> Configuration FAILED - อุปกรณ์ปฏิเสธบางคำสั่ง", "err")
                    else:
                        self.log("> Configuration applied successfully.", "ok")
                        self.log("> Done.", "ok")
            except Exception as e:  # noqa: BLE001
                status, record = "Fail", f"{cmds}\nError: {e}"
                self.log(f"> Error: {e}", "err")
                if isinstance(e, ConnectionError):
                    self.conn = None
                    self._call_main(self._set_status, "Offline")
            finally:
                try:
                    self.db.add_log(self.admin["admin_id"], dev_id,
                                    self.db.template_id(action_name), status, record)
                except Exception as db_err:  # noqa: BLE001
                    self.log(f"> Warning: บันทึกประวัติไม่สำเร็จ ({db_err})", "err")
                self._call_main(self._exec_finished)

        threading.Thread(target=work, daemon=True).start()

    def _exec_finished(self):
        self.busy = False
        self.btn_exec.set_enabled(self.conn is not None)

    # ----------------------------------------------------------------- Close
    def shutdown(self):
        self.alive = False
        conn, self.conn = self.conn, None
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
        if self in NDCSWindow.registry:
            NDCSWindow.registry.remove(self)

    def on_close(self):
        if self.top is self.root:                    # ปิดหน้าต่างหลัก -> ปิดทั้งโปรแกรม
            for w in list(NDCSWindow.registry):
                w.shutdown()
            self.root.destroy()
        else:
            self.shutdown()
            self.top.destroy()


def main():
    root = tk.Tk()
    root.withdraw()
    db = Database()
    dlg = LoginDialog(root, db)
    root.wait_window(dlg)
    if not dlg.result:
        root.destroy()
        return
    root.deiconify()
    NDCSWindow(root, root, db, dlg.result)
    root.mainloop()


if __name__ == "__main__":
    main()
