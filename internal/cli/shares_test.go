package cli

import "testing"

func TestParseQuotaString(t *testing.T) {
	cases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"0", 0, false},
		{"", 0, false},
		{"500M", 500 * 1024 * 1024, false},
		{"10G", 10 * 1024 * 1024 * 1024, false},
		{"1.5GB", int64(1.5 * 1024 * 1024 * 1024), false},
		{"1TB", 1024 * 1024 * 1024 * 1024, false},
		{"-5G", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseQuotaString(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%q: err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Fatalf("%q: got=%d want=%d", tc.in, got, tc.want)
		}
	}
}

func TestParseShareUpdateArgsPreservesUnsetFields(t *testing.T) {
	now := int64(1700000000)

	// V5: 只传 -label 时，SetQuota/SetExpiry/SetNote 必须全部为 false
	req, _, err := parseShareUpdateArgs([]string{"s-a1b2c3", "-label", "新备注"}, now)
	if err != nil {
		t.Fatalf("仅传 -label 失败: %v", err)
	}
	if !req.SetLabel || req.Label != "新备注" || req.SetQuota || req.SetExpiry || req.SetNote {
		t.Fatalf("V5 未传字段不应标记 Set*: %+v", req)
	}

	// 显式传 -quota 0 才将配额清零
	req2, _, err := parseShareUpdateArgs([]string{"s-a1b2c3", "-quota", "0", "-days", "0", "-note", ""}, now)
	if err != nil {
		t.Fatalf("显式传 0 失败: %v", err)
	}
	if !req2.SetQuota || req2.QuotaBytes != 0 || !req2.SetExpiry || req2.ExpiresAt != 0 || !req2.SetNote {
		t.Fatalf("显式传 0/空串应准确标记 Set*: %+v", req2)
	}

	// 传具体配额与天数
	req3, _, err := parseShareUpdateArgs([]string{"s-a1b2c3", "-quota", "500M", "-days", "7"}, now)
	if err != nil {
		t.Fatalf("传 500M/7天 失败: %v", err)
	}
	if !req3.SetQuota || req3.QuotaBytes != 500*1024*1024 || !req3.SetExpiry || req3.ExpiresAt != now+7*86400 {
		t.Fatalf("配额与天数解析不对: %+v", req3)
	}
}
