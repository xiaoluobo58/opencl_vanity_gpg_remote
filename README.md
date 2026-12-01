# opencl_vanity_gpg_remote

使用 GPU（OpenCL）快速生成带有“靓号”的 PGP 密钥！本Fork在原项目的基础上增加了远程计算的支持，你现在可以租用AutoDL等廉价GPU服务器来算号了！这不会泄露你的私钥，程序只会发送公钥给远端GPU进行计算。  

本项目还增加了TUI之支持，算号更加舒适便捷，运行```.\opencl_vanity_gpg.exe tui```以使用TUI模式。不加tui参数的话，则是和原版一样的运行方式  

<img width="1481" height="758" alt="SnowShot_2026-12-02_03-29-24" src="https://github.com/user-attachments/assets/92712cd1-ba88-4d7e-b924-d9627112ff4d" />  
“靓号”指的是带有连号等特定格式的密钥指纹或 ID（例如以 `77777777` 结尾），具体介绍和生成原理请参见：

- [一位 PGP 进步青年的科学算号实践](https://www.douban.com/note/763978955/)
- [某科学的 PGP 算号指南](https://blog.dejavu.moe/posts/the-scientific-vanity-pgp-counting-guide/)


![](https://github.com/user-attachments/assets/e6364d93-fffe-4fcd-9857-b70155e6f476)

简单来说，密钥指纹是密钥生效时间和公钥内容的 SHA-1，通过不断生成密钥和修改时间（成本更低）的暴力遍历方式找到“靓号”。

> [!TIP]
>
> 姊妹项目：使用 WebGL 实现的网页版 [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg)
>
> 实际上这个项目也可以当成是它的“锈化”版…\_φ(･ω･` )

目前最好的同类工具是使用 CPU 的 [RedL0tus/VanityGPG](https://github.com/RedL0tus/VanityGPG) 和使用 GPU（CUDA）的 [cuihaoleo/gpg-fingerprint-filter-gpu](https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu)。这个项目是使用 GPU（OpenCL）实现的，优点当然是开箱即用了。

GitHub Actions 有自动编译好的二进制文件。

> [!NOTE]
>
> 如果你生成了指纹以 `00000000` 结尾的私钥，由于 GnuPG 的一个 bug，它们将无法正常显示信任等级，但是仍然可以使用。相关讨论见 [Issue #5](https://github.com/TransparentLC/opencl_vanity_gpg/issues/5)。

# 使用方法

## 交互式向导

```powershell
.\opencl_vanity_gpg.exe tui
```

用键盘选择 `Local` 或 `Remote`。`Local` 是默认选项，使用本机 OpenCL 设备。选 `Remote` 后，可用 Ctrl+V 粘贴整条 SSH 登录命令，例如 `ssh -p 12345 root@example.com`，然后按 Enter。命令也支持 SSH 别名及 `-i` 身份文件，含空格的路径加引号。系统 OpenSSH 在普通终端中进行验证。Windows 上看到密码提示后可直接输入或粘贴，密码输入隐藏。连接成功后，向导会沿用这个会话列出远端设备。

如果连接失败，向导会显示 OpenSSH 的退出状态和最近的错误输出。用方向键或 Page Up、Page Down 滚动，按 Esc 返回连接表单，按 F2 再次打开错误详情。

在「密钥类型」按 Enter 展开列表，用方向键选择并确认。填写「指纹后缀」和其他搜索设置，然后选择「开始算号」。本机输出目录留空时，向导使用当前目录下的 `./keys`。也可以单独执行「列出设备」。开始后，进度和结果会显示在普通终端。

填写「目标结果数」可在达到指定数量后退出。留空会持续搜索。远端模式下，「达标后远端操作」默认为「保留实例」，也可以选「关闭远端实例」。

最大时间范围默认留空，向导会显示「不限定时间范围可能导致密钥时间戳生成时间严重偏早」。本地留空时，每把候选密钥的搜索量由线程数、迭代次数和有效时间边界决定。远程留空时，每把候选密钥最多搜索 `2^29` 个时间戳。远程填 `0` 时只检查起点。

## 使用远端 GPU

### 部署远端 Worker

在 Linux GPU 主机上准备 OpenCL 驱动和开发库。将二进制安装到 SSH 登录用户的 `~/.local/bin/opencl_vanity_gpg`。

```sh
cargo build --locked --release --no-default-features --features opencl
install -Dm755 target/release/opencl_vanity_gpg "$HOME/.local/bin/opencl_vanity_gpg"
```

本机会通过系统 OpenSSH 启动远端 `worker --stdio`。Worker 接收公钥指纹输入、搜索区间和匹配模式，返回命中的时间戳。GPG 私钥、随机种子和用户 ID 留在本机。控制端复算指纹并确认命中后，在本机重签并写入输出目录。

远端搜索会自动按时间范围调整每批候选公钥的数量。较短的时间范围会把多把公钥合在一次 GPU 计算中，每把仍遵守设置的时间范围。Windows 控制端和 Linux Worker 需要使用同一协议版本。

默认构建包含本地、控制端和 Worker 功能。仅使用远程 GPU 的 Windows 电脑可以构建无需 OpenCL 的控制端。

```powershell
cargo build --locked --release --no-default-features --features controller
```

GitHub Actions 会分别打包 `opencl_vanity_gpg-worker-*`（Linux）和 `opencl_vanity_gpg-controller-*`（Windows）。

### 从命令行连接

命令行的 `remote` 模式使用非交互 SSH 登录。先确认远端主机密钥，并配置公钥登录。`--ssh-port` 和 `--ssh-identity` 可选。省略时由系统 OpenSSH 读取配置。

```powershell
.\opencl_vanity_gpg.exe remote --ssh gpuuser@gpu.example.com --list-device

.\opencl_vanity_gpg.exe remote --ssh gpuuser@gpu.example.com `
  --ssh-port 2222 --ssh-identity "$env:USERPROFILE\.ssh\id_ed25519" `
  -d 0 -p 1234 -o .\keys --oneshot
```

在 `~/.ssh/config` 中设置 `Host vanity-gpu` 后，可以省略 `--ssh`。远程搜索使用 `--pattern` 并要求提供本机输出目录，私钥内容仅写入该目录。自定义 `--filter` 用于本地搜索。

使用 `--count N` 指定结果数，原有 `--oneshot` 等价于 `--count 1`。自动关机需要新版 Linux Worker，达标且密钥全部保存到本机后，Worker 调用 AutoDL 提供的 `/usr/bin/shutdown`。按量实例的运行计费在实例关机后结束，付费存储按其计费规则结算。 [AutoDL 自动关机](https://www.autodl.com/docs/save_money/) · [AutoDL 计费说明](https://autodl.com/docs/price/)

```powershell
.\opencl_vanity_gpg.exe remote -p 1234 -o .\keys --count 3 --shutdown-remote
```

## 本地命令行

```console
$ opencl_vanity_gpg -h
Usage: opencl_vanity_gpg [OPTIONS]

Options:
  -c, --cipher-suite <CIPHER_SUITE>
          Cipher suite of the vanity key
          ed25519, ecdsa-****, rsa**** => Primary key
          cv25519,  ecdh-****          => Subkey
          Use gpg CLI for further editing of the key. [default: ed25519] [possible values: ed25519, cv25519, rsa2048, rsa3072, rsa4096, ecdh-p256, ecdh-p384, ecdh-p521, ecdsa-p256, ecdsa-p384, ecdsa-p521]
  -u, --user-id <USER_ID>
          OpenPGP compatible user ID [default: "Dummy <dummy@example.com>"]
  -p, --pattern <PATTERN>
          A pattern less than 40 chars for matching fingerprints
          > Format:
          * 0-9A-F are fixed, G-Z are wildcards
          * Other chars will be ignored
          * Case insensitive
          > Example:
          * 11XXXX** may output a fingerprint ends with 11222234 or 11AAAABF
          * 11XXYYZZ may output a fingerprint ends with 11223344 or 11AABBCC
  -f, --filter <FILTER>
          OpenCL kernel function for uint h[5] for matching fingerprints
          Ignore the pattern and no estimate is given if this has been set
          > Example:
          * (h[4] & 0xFFFF)     == 0x1234     outputs a fingerprint ends with 1234
          * (h[0] & 0xFFFF0000) == 0xABCD0000 outputs a fingerprint starts with ABCD
  -o, --output <OUTPUT>
          The dir where the vanity keys are saved
  -d, --device <DEVICE>
          Device ID to use
  -t, --thread <THREAD>
          Adjust it to maximum your device's usage
  -i, --iteration <ITERATION>
          Adjust it to maximum your device's usage [default: 512]
      --timeout <TIMEOUT>
          Exit after a specified time in seconds
      --oneshot
          Exit after getting a vanity key
      --count <COUNT>
          Exit after this many verified matches
      --no-progress
          Don't print progress
      --no-secret-key-logging
          Don't print armored secret key
      --list-device
          Show available OpenCL devices then exit
      --future-timestamp
          Generate keys with future timestamps instead of past timestamps
          When true: search from start_timestamp forward in time (start_timestamp + 0 to max_time_range)
          When false: search from start_timestamp backward in time (start_timestamp - max_time_range to start_timestamp - 0)
      --start-timestamp <START_TIMESTAMP>
          Custom timestamp to start searching from (Unix timestamp)
          This is the base time point from which the search begins
          If not specified, uses current time as the starting point
          Example: 1640995200 (Jan 1, 2022 00:00:00 UTC)
      --max-time-range <MAX_TIME_RANGE>
          Maximum time range to search in seconds
          future_timestamp=true: search from start_timestamp to (start_timestamp + max_time_range)
          future_timestamp=false: search from (start_timestamp - max_time_range) to start_timestamp
  -h, --help
          Print help
  -V, --version
          Print version

$ opencl_vanity_gpg -p 11XXYYZZ --oneshot
[2025-01-08T19:00:25Z INFO  opencl_vanity_gpg] Using device: Apple M1 Pro
[2025-01-08T19:00:25Z INFO  opencl_vanity_gpg] Auto set thread: 1048576
[2025-01-08T19:00:25Z INFO  opencl_vanity_gpg] You will get vanity keys created after 2008-01-05T00:11:53.021Z
[2025-01-08T19:00:25Z WARN  opencl_vanity_gpg] No output dir given. Generated vanity keys will not be saved.
[2025-01-08T19:00:26Z INFO  opencl_vanity_gpg::utils::vanity_key] Get a vanity key:
-----BEGIN PGP PRIVATE KEY BLOCK-----

xVgER4EupBYJKwYBBAHaRw8BAQdAI4vIy0CaErtwj1iAQInMQYwIz4BMo30MfS1s
Kg0FYMUAAP4oOaeAXKE3fHhq1H28qYI+j7awA2iYQW7+fgTODpyXWxAfzRlEdW1t
eSA8ZHVtbXlAZXhhbXBsZS5jb20+wo4EEBYIADYCGQEFAmd+y0oCGwMECwkIBwUV
CgkICwUWAgMBAAEnFiEEucj6sO6iKUnbGDpx5F4DcRHMZiIACgkQ5F4DcRHMZiJ0
iQD/cUPO7lBsDbg5wyFwXalTvzcac8865OakjsdmA+bJPc8A/insYTxgzA/boh7i
ieogUSu64E0VyYGnfjcnIMX33mQPx10ER4EupBIKKwYBBAGXVQEFAQEHQPHXTpFg
T6dZ/eudJ0W+JzzfuzK8cCWlDcaWD/DEogVRAwEIBwAA/2I4tvG84tjPcZGxClnJ
nUpTRDrLvKtelZ5QBZLJbNJoEjXCeAQYFggAIAUCZ37LSgIbDBYhBLnI+rDuoilJ
2xg6ceReA3ERzGYiAAoJEOReA3ERzGYi8QwBAPr0n0eGhbNt5PMUfDccx4ttthFm
xsCkD3wdoVaA7t/BAQCvPyuVmtJN4M8gsYNRZYEfLwb1BIckohZv+svENGSqAw==
=ZeYm
-----END PGP PRIVATE KEY BLOCK-----

[2025-01-08T19:00:26Z INFO  opencl_vanity_gpg::utils::vanity_key] Created at: 2008-01-06T19:40:20.000Z (1199648420)
[2025-01-08T19:00:26Z INFO  opencl_vanity_gpg::utils::vanity_key] Fingerprint #0: B9C8FAB0EEA22949DB183A71E45E037111CC6622
[2025-01-08T19:00:26Z INFO  opencl_vanity_gpg::utils::vanity_key] Fingerprint #1: 7FBC6D063D9C4CF4C281E8A14876C8831552E9B4
[2025-01-08T19:00:26Z INFO  opencl_vanity_gpg] Hashed: 536.87M (512.00x) Time: 1.53s Speed: 351.76M hash/s
```

一个 Curve25519 的密钥由用来签名和认证的 Ed25519 主密钥和用来加密的 Cv25519 子密钥组成。VanityGPG [只能生成主密钥为“靓号”的密钥](https://github.com/RedL0tus/VanityGPG/issues/5)，而这个项目也可以生成子密钥为“靓号”的密钥（只需要添加参数 `-c cv25519` 即可）。对于其他 NISP P-\*\*\* 的椭圆曲线的密钥也是类似的。

# 性能对比

| Repo | 计算方式 | 速度（hash/s） | 注释 |
| - | - | - | - |
| [RedL0tus/VanityGPG](https://github.com/RedL0tus/VanityGPG) | CPU | 165m | Xeon w5-2465X ×16 cores <br> Arch Linux |
| 这个项目 | CPU | 120m | Xeon w5-2465X ×16 cores <br> Arch Linux <br> CPU 也可以是 OpenCL 的计算设备，虽然性能损耗比较严重…… |
| [cuihaoleo/gpg-fingerprint-filter-gpu](https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu) | GPU | 1b | A16 1/8 <br> Ubuntu 24.04 |
| 这个项目 | GPU | 1.5b | A16 1/8 <br> Ubuntu 24.04 |
| [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg) | GPU | 2b | GTX 1070 <br> Windows 11 |
| 这个项目 | GPU | 3b | GTX 1070 <br> Windows 11 |
| [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg) | GPU | 7b | RTX A5500 <br> Windows 11 |
| 这个项目 | GPU | 12b | RTX A5500 <br> Windows 11 |
| 这个项目 | GPU | 32b | RTX 4090 <br> Ubuntu 22.04 |
| 这个项目 | GPU | 240m | RTX 4090 <br> Ubuntu 22.04 rsa4096 |
| 这个项目 | GPU | 42b | RTX 5090 <br> Windows 11 |
| 这个项目 | GPU | 380m | Apple M1 Pro |
| 这个项目 | GPU | 1.6b | Apple M4 Pro |

除另有标注外，以上的速度均为生成 cv25519 类型的密钥的速度。
