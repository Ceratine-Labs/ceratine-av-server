package central

import (
	"testing"
	"time"
)

// A server is sent the list when what it names changed, the key did, or its
// copy was signed a week before ours; not because it was signed again today.
func TestTheListIsSentAgainOnlyWhenItMatters(t *testing.T) {
	now := time.Unix(1_797_000_000, 0)
	tag := func(release, epoch int64, ago time.Duration) string { return listTag(release, epoch, now.Add(-ago)) }
	const day = 24 * time.Hour
	for name, x := range map[string]struct {
		header string
		same   bool
	}{
		"the very one":              {tag(4, 1, 0), true},
		"signed yesterday":          {tag(4, 1, day), true},
		"signed six days ago":       {tag(4, 1, 6*day), true},
		"signed a week ago":         {tag(4, 1, 7*day), false},
		"an older list":             {tag(3, 1, day), false},
		"a newer list than ours":    {tag(5, 1, 0), false},
		"another key":               {tag(4, 2, day), false},
		"signed after ours":         {tag(4, 1, -day), false},
		"weak, among others":        {`"other", W/` + tag(4, 1, day), true},
		"a tag from before":         {`"3f1c0a"`, false},
		"a tag with something more": {`"4.1.1796999999x"`, false},
		"without its marks":         {"4.1.1796999999", false},
		"none":                      {"", false},
		"any":                       {"*", false}, // it would leave a server without a list for good
	} {
		if _, same := hasList(x.header, 4, 1, now); same != x.same {
			t.Errorf("%s: %v", name, same)
		}
	}
	if SameFor*2 >= ListLife {
		t.Error("a machine's copy could run out before it is sent again")
	}
}
