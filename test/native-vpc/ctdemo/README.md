# VNI CT key demo（#89）

在已挂载 bpffs 且具备 BPF 权限的 Linux 测试机运行：

```sh
go test -count=1 -tags privileged_tests -v ./test/native-vpc/ctdemo
```

测试临时创建一张固定的 `LRU_HASH`，使用 20 字节测试 key：

```text
14 字节 IPv4 tuple + 2 字节零填充 + 4 字节主机序 VNI
```

它验证：

- 相同 tuple、不同 VNI 可以同时存在于同一张 map。
- VNI 7 和 VNI 8 的 lookup 互不命中。
- 没有 scope 的 key 不会命中 VNI 条目。
- pinned map 关闭并重开后 key/value 保持可读。
- 一个实际 BPF SocketFilter 能使用扩展 key 完成 lookup。

测试不挂载 endpoint 程序，不访问现有 Cilium pin，也不修改生产 map。测试中的 key/value 容量不是生产配置建议。

这个 demo 只证明“固定 map + `VNI + tuple`”的内核 map 和 verifier 基础可行，不能替代 Cilium CT/NAT helper、reply、related、GC、restore 或真实 endpoint E2E。在 `20-policies.sh` 之后运行 `bash test/native-vpc/31-ct-scope.sh`，验证同节点 vpc-b/c 的相同 TCP 五元组、源身份和 ICMP related 条目。
