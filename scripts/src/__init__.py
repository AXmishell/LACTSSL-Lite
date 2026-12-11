"""LACTSSL-Lite 开发脚本共享模块。

各入口脚本（build.py、test.py 等）只保留命令行解析与流程编排，
可复用的逻辑统一放在本包内：

  common      仓库路径、命令查找与子进程执行
  buildtime   构建时间（RFC3339）与日期版本号
  fsutil      文件遍历、gzip 预压缩、SHA-256 与 zip 打包
  frontend    前端依赖安装与构建
  toolchain   目标平台、架构与 C 工具链探测
  gobuild     Go 二进制构建（ldflags 与环境变量）
  pluginindex 插件索引、Lua 哈希与索引文件哈希校验
  pluginfix   按 Lua 源码校正索引中的哈希
"""
