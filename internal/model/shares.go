package model

const (
	// SharePortMin / SharePortMax 定义受控分享专用端口池（100 个端口，云安全组只需放行一条范围规则）。
	SharePortMin = 20000
	SharePortMax = 20099
	// MaxShares 是单台 VPS 允许创建的受控分享上限，防止端口与内核规则过度膨胀。
	MaxShares = 20
)

// ShareReality 保存单条受控分享的独立 REALITY 凭据与端口。
type ShareReality struct {
	Port int    `json:"port"`
	UUID string `json:"uuid"`
}

// ShareHy2 保存单条受控分享的独立 Hysteria2 凭据与端口。
type ShareHy2 struct {
	Port     int    `json:"port"`
	Password string `json:"password"`
}

// ShareRecord 是远端 /etc/vpsladder/shares.json 中的单条受控分享记录（不含主节点凭据）。
type ShareRecord struct {
	ID           string        `json:"id"`
	Label        string        `json:"label"`
	CreatedAt    int64         `json:"created_at"`
	ExpiresAt    int64         `json:"expires_at"`              // UNIX 秒；0 表示永久
	QuotaBytes   int64         `json:"quota_bytes"`             // 上+下总配额（字节）；0 表示不限
	Enabled      bool          `json:"enabled"`                 // 用户手动启停状态
	PausedReason string        `json:"paused_reason,omitempty"` // "" / "manual" / "expired" / "over_quota"
	Port         int           `json:"port"`                    // 同分享 TCP/UDP 共用端口号
	Reality      *ShareReality `json:"reality,omitempty"`
	Hy2          *ShareHy2     `json:"hy2,omitempty"`
	Note         string        `json:"note,omitempty"`
}

// ShareStore 是远端 /etc/vpsladder/shares.json 的根结构（0600 root）。
type ShareStore struct {
	Version  int           `json:"v"`
	Revision int64         `json:"revision,omitempty"` // 乐观锁递增版本号，用于多设备并发写冲突校验
	Node     string        `json:"node"`
	NextID   int           `json:"next_id"`
	Shares   []ShareRecord `json:"shares"`
}

// ShareUsage 是远端 share-guard.sh 汇总的单条分享实时累计用量与阻断状态。
type ShareUsage struct {
	ID         string `json:"id"`
	AccUp      int64  `json:"accUp"`
	AccDown    int64  `json:"accDown"`
	LastUp     int64  `json:"lastUp"`
	LastDown   int64  `json:"lastDown"`
	Blocked    bool   `json:"blocked"`
	Reason     string `json:"reason,omitempty"`
	ObservedAt int64  `json:"observedAt,omitempty"`
}

// ShareView 是返回给桌面端与 CLI 展示的单条受控分享视图（含分享链接、状态与累计流量）。
type ShareView struct {
	ID             string   `json:"id"`
	Label          string   `json:"label"`
	Note           string   `json:"note,omitempty"`
	CreatedAt      int64    `json:"createdAt"`
	ExpiresAt      int64    `json:"expiresAt"`
	QuotaBytes     int64    `json:"quotaBytes"`
	Enabled        bool     `json:"enabled"`
	Status         string   `json:"status"` // active | paused | expired | over_quota
	PausedReason   string   `json:"pausedReason,omitempty"`
	Port           int      `json:"port"`
	HasReality     bool     `json:"hasReality"`
	HasHy2         bool     `json:"hasHy2"`
	Hy2Pinned      bool     `json:"hy2Pinned"`
	UsedUp         int64    `json:"usedUp"`
	UsedDown       int64    `json:"usedDown"`
	UsedTotal      int64    `json:"usedTotal"`
	BlockedByGuard bool     `json:"blockedByGuard"`
	AppLink        string   `json:"appLink"`
	GeneralLinks   []string `json:"generalLinks"`
}

// SharesSnapshot 是某节点的受控分享总览。
type SharesSnapshot struct {
	Node             string      `json:"node"`
	Host             string      `json:"host"`
	Layout           string      `json:"layout"`
	CounterBackend   string      `json:"counterBackend"` // nft | iptables | none
	GuardTimerActive bool        `json:"guardTimerActive"`
	PortPool         string      `json:"portPool"`
	MaxShares        int         `json:"maxShares"`
	ConfigDrifted    bool        `json:"configDrifted,omitempty"`    // 远端主节点配置与本地档案不一致时为 true（需先刷新挂接）
	DriftReason      string      `json:"driftReason,omitempty"`
	ConfigCheckError string      `json:"configCheckError,omitempty"` // N4: 一致性校验本身因网络/读取出错时的提示（与真正漂移区分）
	Shares           []ShareView `json:"shares"`
}
