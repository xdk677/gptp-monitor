# gPTP 时钟监控 · gptp-monitor

增加无显示器环境下的界面启动回归，并提供 Windows 目录版构建及启动检查。

## 快速开始

解压后运行 GPTPSyncMonitor.exe。先核对网卡和域号。仅在获准的测试网络运行主时钟。

## 从源码验证

Windows x64 使用 Python 3.12。先创建并激活独立虚拟环境，在仓库根目录执行以下命令。便携版请完整解压，保留 _internal 目录。重新打包前先移走上次构建目录及用户数据。

~~~
python -m pip install -e ".[dev]"
python -m pytest tests
python build_portable.py
~~~

### 自检
可运行 GPTPSyncMonitor.exe --offscreen --smoke-ui 检查本机 Qt 运行时。打包验证环境使用 Python 3.12 和 PyInstaller 6.22.3，原有 dev 依赖锁定的是 6.20.0。离线自检不会验证 Npcap 及实际网卡。

## 2027-01-02 验证记录

135 项测试通过，打包后的界面启动和退出检查通过。

本次未进行网卡抓包、发包和对时精度验收。实际收发依赖兼容的 Npcap 驱动，安装包不含驱动。

基线提交为 3f6558ed2712。请在独立目录核对本分支后再决定是否合入主分支。
