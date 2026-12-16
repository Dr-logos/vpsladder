package cli

import (
	"reflect"
	"testing"
)

func TestReorderFlagsAllowsPositionalBeforeOptions(t *testing.T) {
	got := reorderFlags([]string{"my-vps", "-out", `D:\export`, "-print"}, map[string]bool{"out": true})
	want := []string{"-out", `D:\export`, "-print", "my-vps"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v want=%v", got, want)
	}

	got2 := reorderFlags([]string{"my-vps", "-out=D:\\export", "-print"}, map[string]bool{"out": true})
	want2 := []string{"-out=D:\\export", "-print", "my-vps"}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("got=%v want=%v", got2, want2)
	}

	got3 := reorderFlags([]string{"my-vps", "-purge"}, nil)
	want3 := []string{"-purge", "my-vps"}
	if !reflect.DeepEqual(got3, want3) {
		t.Fatalf("got=%v want=%v", got3, want3)
	}
}
