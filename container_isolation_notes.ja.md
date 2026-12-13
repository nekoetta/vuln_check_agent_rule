> 正本（英語版）: [container_isolation_notes.md](./container_isolation_notes.md)

# コンテナ隔離（gVisor / Kata / Firecracker）の整理メモ

公開版 `defending-code-reference-harness`
を調べる中で出てきた、コンテナの隔離まわりの Q&A
をまとめたものです。内容は説明時点の知識に基づき、Kata
など個別のバージョン依存の 部分は未検証です。

## 1. gVisor と `vp-internal`

- **gVisor** はコンテナランタイムです（実行ファイルは
  `runsc`）。ユーザー空間の疑似カーネル
  （Sentry）がシステムコールを受けるので、ホストカーネルに届く攻撃面が狭まります。
- **`vp-internal`** はランタイムではなく、Docker
  のネットワーク名です（`--internal` 付きで作成）。
  外部へ出られないネットワークで、外に出る通信はプロキシ経由で許可リストの宛先
  （既定 `api.anthropic.com:443`）だけに限ります。
- 公開版は、gVisor（カーネル境界の隔離）と `vp-internal` +
  プロキシ（通信の制限）を組み合わせています。 手元の旧版は `--network none`
  で、サンドボックスの強制もありませんでした。

## 2. コンテナの層構造

| 層                                    | 役割                                       | 例                                        |
| ------------------------------------- | ------------------------------------------ | ----------------------------------------- |
| コンテナエンジン / 高レベルランタイム | イメージ管理、コンテナのライフサイクル     | Docker、containerd、CRI-O、Podman         |
| 低レベルランタイム（OCI ランタイム）  | namespace や cgroup を作り、プロセスを起動 | runc、crun、runsc（gVisor）、kata-runtime |

- Docker は `dockerd → containerd → runc` の順に呼びます。
- **Podman は containerd を使いません。** `podman → conmon → OCI ランタイム`
  と直接呼びます。 このため `podman → containerd → kata → firecracker`
  の経路は存在しません。

## 3. Podman と gVisor・セキュリティの比較

- Podman は、デーモンがなく、rootless が標準的で、コンテナ内の root
  がホストでは一般ユーザーになる点で、 通常の Docker
  より有利です。ただし、既定ランタイムではホストカーネルを共有するため、
  カーネル脆弱性による脱出は防げません。
- gVisor は、このカーネル共有の問題に対する対策です。Podman と gVisor
  は守る場所が違い、 組み合わせるものです。ただし rootless と runsc
  の組み合わせは制約が多く、動かない環境があります。
- Podman + runsc は、軽量な構成では有力ですが、「最強」ではありません。
  隔離の強さでは、microVM（Kata / Firecracker）のほうが強いです。
- 隔離とは別に、「何を渡すか」（API
  キー、書き込み可能なマウント、外部通信の許可範囲）の設計も効きます。

## 4. microVM（Kata / Firecracker）

どちらも、ハードウェア仮想化で、コンテナごとに専用のゲストカーネルを持つ軽量 VM
を立てます。 コンテナ内で何が起きても、ゲストカーネルの範囲で止まります。

|                      | gVisor                             | Kata / Firecracker                   |
| -------------------- | ---------------------------------- | ------------------------------------ |
| 隔離の仕組み         | ユーザー空間の疑似カーネル         | ハードウェア仮想化（ゲストカーネル） |
| ホストカーネルの共有 | あり（絞られたシステムコールのみ） | なし                                 |
| 互換性               | 一部のシステムコールが未対応       | ほぼ完全                             |
| 前提                 | KVM 不要                           | KVM 必須                             |
| 攻撃面               | Sentry                             | ハイパーバイザ（VMM）                |

- **Firecracker**: AWS 製の Rust 製
  VMM。デバイスが最小で、起動が速くメモリのオーバーヘッドも小さい。
  単体ではコンテナランタイムではなく、ネットワークやファイル共有も自前で用意する必要があります。
- **Kata Containers**: OCI 互換のランタイムで、コンテナ（Pod）ごとに軽量 VM
  を立てます。 VMM は QEMU、Cloud Hypervisor、Firecracker から選べます。
- **Cloud Hypervisor**: Firecracker と同じく Rust 製（`rust-vmm` ベース）の VMM
  です。 Kata が公式にサポートし、通常のオーバーレイ型のイメージ管理で使えます。
- QEMU は C 製で、機能は豊富ですが、コードが大きく攻撃面も広くなります。
- microVM の中では、Kata が用意する最小構成のゲストカーネルが動きます。 利用者が
  OS を別途インストールするわけではなく、コンテナ終了とともに VM
  も破棄されます。

## 5. KVM と WSL2

- **KVM** は Linux カーネルの仮想化機能で、Intel VT-x や AMD-V
  を使います。`/dev/kvm` 経由で、 QEMU、Firecracker、Cloud Hypervisor が VM
  を作ります。
- WSL2 自体が Hyper-V 上の軽量 VM なので、WSL2 での KVM は入れ子の仮想化（nested
  virtualization）です。 Hyper-V が、ゲストの Linux にも VT-x
  の機能を見せることで成り立ちます。
- 性能は少し落ちます。Windows や WSL2
  の更新で挙動が変わる可能性があるので、検証や開発向けです。

この環境の確認結果（2026-12-08）:

| 項目                     | 結果                                                                   |
| ------------------------ | ---------------------------------------------------------------------- |
| `/dev/kvm`               | あり（`root:root`、モード `0660`）                                     |
| カーネルモジュール       | `kvm`、`kvm_intel` がロード済み                                        |
| CPU                      | 12th Gen Intel i5-1245U（`vmx` 見える）                                |
| WSL2 カーネル            | 6.18.33.2                                                              |
| 現在のユーザー           | `kvm` グループに未所属（root で動かすか、グループに追加する）          |
| インストール済みのツール | Podman のみ（Docker、containerd、nerdctl、Kata、Firecracker は未導入） |

## 6. ネットワーク

- microVM でも、通常のコンテナと同様にホストや外部と通信できます。 Kata
  は、Docker や containerd が作るネットワーク（bridge と veth）を、仮想
  NIC（virtio-net）に つなぎ直します。ファイル共有は virtio-fs、制御通信は vsock
  です。
- Firecracker はネットワークもファイル共有も自前で用意する必要があり、 通常は
  Kata や `firecracker-containerd` を介して使います。
- 隔離の強さと通信の許可範囲は別問題です。通信を開放すれば、microVM
  の中のコードもその範囲に接続できます。
  内部専用ネットワークとプロキシの許可リストで絞る設計が必要です。

## 7. 構成の選び方

| 構成                                                   | 可否・特徴                                       |
| ------------------------------------------------------ | ------------------------------------------------ |
| podman → kata（QEMU / Cloud Hypervisor）               | 可能。手軽で、Kata のインストールだけで済む      |
| podman → kata → firecracker                            | 難しい。devmapper のブロックデバイスが前提のため |
| nerdctl（または ctr）→ containerd → kata → firecracker | 可能。Kata 公式がサポートする経路                |
| Kubernetes → containerd → kata                         | 可能（RuntimeClass で指定）                      |

- Firecracker を使うなら、containerd を使う必要があります。`nerdctl` を使えば
  Docker に近い操作性です。 `--snapshotter devmapper` と
  `--runtime io.containerd.kata-fc.v2` の指定が要ります。
- Podman のイメージと containerd のイメージは別管理です（`podman save` して
  `nerdctl load` で移せます）。
- Rust 製 VMM に魅力を感じるなら、**Cloud Hypervisor** を選ぶと、Rust
  と手軽さを両立できます。 Firecracker
  の強み（起動の速さ、最小のメモリ）は、数千台規模の VM を扱う用途で効くもので、
  エージェント数体のサンドボックスでは差が小さいです。

## 8. セットアップ手順（テンプレート）

未検証のテンプレートです。パスやランタイム名は、入れる Kata
のバージョンの公式ドキュメントで確認してください。 同じ内容を、ファイル単位で
`Dockerfile`、`containerd-kata-fc.toml`、`README.md` にも置いています。

### 8.1 通常のコンテナとの違い

- `Dockerfile` は通常のコンテナと同じです。microVM
  の使用は、実行時のランタイム指定で決まります。
- Firecracker は、containerd と devmapper スナップショッタが必要です。Docker と
  Podman では、Kata + Firecracker を動かせません。
- Kata の既定 VMM（QEMU / Cloud
  Hypervisor）は、通常のオーバーレイ型のストレージで、Docker、Podman、containerd
  のどれからでも使えます。

| 目的                            | エンジン                       | ランタイム                 |
| ------------------------------- | ------------------------------ | -------------------------- |
| Kata（QEMU / Cloud Hypervisor） | podman、docker、containerd     | `kata`                     |
| Kata + Firecracker              | containerd（+ nerdctl か ctr） | `io.containerd.kata-fc.v2` |

### 8.2 前提（この WSL2 環境で確認済みの内容）

- `/dev/kvm` があり、`kvm_intel` がロードされている。
- `/dev/kvm` は `root:root`、モード `0660` なので、rootful の containerd /
  podman で動かすか、ユーザーを `kvm` グループに追加する。
- 導入済みのツールは Podman のみ。containerd、nerdctl、Kata、Firecracker
  は未導入。

### 8.3 ワークロード用の Dockerfile

非 root ユーザーで動く最小構成の例です。ランタイムに依存しません。

```dockerfile
FROM debian:bookworm-slim

# Keep the package list minimal: every package is attack surface inside the guest.
RUN apt-get update \
&& apt-get install -y --no-install-recommends ca-certificates \
&& rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user inside the guest as defense in depth.
RUN useradd --create-home --uid 10001 sandbox
USER sandbox
WORKDIR /home/sandbox/work

# Replace with the real workload.
CMD ["sh", "-c", "uname -a && id && echo hello from the sandbox"]
```

ビルド:

```bash
podman build -t sandbox-workload:latest .
```

containerd で使う場合は、Podman で作って書き出す（`podman save` と
`nerdctl load`）か、`nerdctl build` で作り直します。

### 8.4 Podman + Kata + Cloud Hypervisor（containerd 不要）

Cloud Hypervisor は Rust 製の VMM で、Kata
が公式にサポートしています（`configuration-clh.toml`）。
通常のオーバーレイ型のストレージで動くので、Podman から使えます。

1. Kata の静的バンドル（リリースの tarball）を `/opt/kata` に展開します。
   ランタイム、ゲストカーネル、ゲストイメージ、Cloud Hypervisor、QEMU
   が入っています。
2. Kata が既定で選ぶ VMM を Cloud Hypervisor にします。Kata は
   `/etc/kata-containers/configuration.toml` を 最初に読むので、CLH
   の設定へシンボリックリンクを張ります。

```bash
sudo mkdir -p /etc/kata-containers
sudo ln -sf /opt/kata/share/defaults/kata-containers/configuration-clh.toml \
/etc/kata-containers/configuration.toml
```

3. `/etc/containers/containers.conf` で、Podman にランタイムを登録します。

```toml
[engine.runtimes]
kata = ["/opt/kata/bin/kata-runtime"]
```

4. root で実行します（この環境では `/dev/kvm` が `root:root` のため）。

```bash
sudo podman run --rm --runtime kata sandbox-workload:latest
```

コンテナ内の `uname -r` が、WSL2 のカーネルバージョンと違えば、microVM
で動いています。 QEMU に切り替えるには、シンボリックリンクの向き先を
`configuration-qemu.toml` に変えます。

### 8.5 Kata + Firecracker（containerd + devmapper）

1. containerd、nerdctl、Firecracker 入りの Kata
   静的バンドルをインストールします。
2. containerd の devmapper スナップショッタのドキュメントに沿って、devmapper の
   thin pool（`devpool`）を作ります。
3. 次の設定を `/etc/containerd/config.toml` に追記し、containerd
   を再起動します。

```toml
version = 2

# Firecracker needs a block-device snapshotter; overlayfs is not usable.
[plugins."io.containerd.snapshotter.v1.devmapper"]
pool_name = "devpool"
root_path = "/var/lib/containerd/devmapper"
base_image_size = "10GB"
discard_blocks = true

# Kata with Firecracker as the VMM.
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata-fc]
runtime_type = "io.containerd.kata-fc.v2"
privileged_without_host_devices = true
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata-fc.options]
ConfigPath = "/opt/kata/share/defaults/kata-containers/configuration-fc.toml"

# Kata with the default VMM (QEMU / Cloud Hypervisor): works with overlayfs.
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata]
runtime_type = "io.containerd.kata.v2"
privileged_without_host_devices = true
```

4. 実行します。

```bash
sudo ctr image pull docker.io/library/debian:bookworm-slim
sudo ctr run --rm --snapshotter devmapper \
--runtime io.containerd.run.kata-fc.v2 \
docker.io/library/debian:bookworm-slim fc-test uname -a
```

### 8.6 ネットワークの扱い

microVM
にも、ネットワークの経路があります。信頼できないワークロードでは、内部専用のネットワークに接続し、
特定の宛先だけをプロキシ経由で許可する構成にします。

## 9. 補足（公開版ハーネスの扱い）

- 公開版は「メンテナンスなし、コントリビュート不可」です。取り込むなら、更新を追う前提ではなく、
  スナップショットとして扱います。
- 公開版は Docker
  前提（`docker run --runtime`、`docker inspect`、`docker network create --internal`）で、
  Podman や Kata に使うには `docker_ops.py` と `sandbox.py` の修正が要ります。
- `security-review`
  スキルは、ランブックをテンプレートの元ネタとして参照するだけで、
  公開版との差分による実質的な影響はありません。
