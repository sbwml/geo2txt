# geo2txt - GeoSite & GeoIP 流式解包 / 查看工具

用于查看和解包 `geosite.dat` / `geoip.dat` 的命令行工具。采用 `mmap` 零拷贝与流式解析，尽可能保持低内存开销，适用于 OpenWrt 等低内存路由器环境。

## 使用方法

```bash
geo2txt <geosite|geoip> -f <dat文件路径> [选项]
```

### 参数说明

- `-f, --file`：输入的 `.dat` 文件路径（必填）。
- `-e, --export`：指定要导出的类别。
  - 支持多次使用：`-e cn -e apple`
  - 支持逗号分隔：`-e cn,apple`
  - 支持属性过滤（geosite）：`-e steam@cn`
  - 支持全部导出：`-e all`
  - 若不传 `-e`，则只列出文件内包含的所有类别名称及规则数量。
- `-o, --out`：指定输出目录。若指定，则按类别独立导出为 `geosite_<name>.txt` 或 `geoip_<name>.txt` 文件；若未指定，默认输出到终端（stdout）。
- `-v, --verbose`：显示运行时内存与 GC 统计信息。

### 命令示例

```bash
# 查看 geosite.dat 包含的所有类别
./geo2txt geosite -f geosite.dat

# 导出 geosite 的 cn 和 apple 规则到终端
./geo2txt geosite -f geosite.dat -e cn -e apple

# 导出 geosite 包含属性的特定规则（如 steam@cn）
./geo2txt geosite -f geosite.dat -e steam@cn

# 导出 geoip 的 cn 和 us 规则到指定目录
./geo2txt geoip -f geoip.dat -e cn,us -o ./output

# 解包 geosite.dat 中的所有类别到指定目录
./geo2txt geosite -f geosite.dat -e all -o ./output
```

## 解包格式

### geosite
- `full:example.com`：完整匹配
- `domain:example.com`：域名及子域名匹配
- `regexp:^facebook`：正则表达式匹配
- `keyword:example`：关键字匹配

### geoip
- `1.1.1.0/24`：IPv4 CIDR
- `2001:db8::/32`：IPv6 CIDR

