# Linux 版使用说明（Apache 站点）

本程序同一份代码在 Windows 和 Linux 上都能运行：自动识别本机 IIS（仅 Windows）和
Apache 站点，管理防护规则、拦截/操作日志，并真实扫描网页木马。注意它仍是本地
管理控制台，不会像原版那样在 Apache/IIS 管道里实时拦截流量。

## 在 Linux 上编译

先装 Rust（https://rustup.rs 的官方脚本，或发行版仓库的 rust/cargo），
Debian/Ubuntu 还需要图形库开发包（`build-linux.sh` 文件头有清单），然后：

```bash
cd app
./build-linux.sh
```

产物在 `app/dist-linux/safedog-local-console`，桌面菜单文件是
`safedog-local-console.desktop`。

## 运行方式

- 图形界面：需要桌面环境（X11/Wayland）。在纯服务器上可先装 Xvfb 再运行：
  `xvfb-run ./dist-linux/safedog-local-console`
- 无桌面直接用（推荐服务器）：

```bash
# 扫描网站目录找木马（只报告，不删文件）
./dist-linux/safedog-local-console --scan /var/www/html
./dist-linux/safedog-local-console --scan /var/www/html --exts php,jsp,asp,aspx

# 看自动识别到的 Apache 站点
./dist-linux/safedog-local-console --detect-sites
```

## Apache 配置在哪找

自动按顺序查看这些主配置文件，解析其中的 VirtualHost、DocumentRoot、Listen
以及 Include/IncludeOptional 引入的虚拟主机文件：

- Debian/Ubuntu：`/etc/apache2/apache2.conf`（含 sites-enabled）
- RHEL/CentOS/Fedora：`/etc/httpd/conf/httpd.conf`（含 conf.d）
- 其他：`/usr/local/apache2/conf/httpd.conf`、`/opt/apache2/conf/httpd.conf`

配置文件不在默认位置时，先设环境变量再运行：
`SAFEDOG_APACHE_CONF=/你的路径/httpd.conf ./dist-linux/safedog-local-console`

## 数据存哪

Linux 默认存放在 `~/.local/share/safedog_data/`（或 `$XDG_DATA_HOME/safedog_data`），
也可以用 `SAFEDOG_DATA_DIR` 指定目录。首次打开图形界面时设置一个本机密码即可，
不需要联网登录。
