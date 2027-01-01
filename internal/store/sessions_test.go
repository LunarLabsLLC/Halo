package store_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"halo/internal/store"
	"halo/internal/testdb"
)

func TestSessionAMR(t *testing.T) {
	for _, c := range []struct {
		method       string
		secondFactor bool
		want         []string
	}{
		{"passkey", false, []string{"hwk"}},
		{"passkey", true, []string{"hwk", "mfa"}},
		{"security-key", false, []string{"hwk"}},
		{"security-key", true, []string{"hwk", "mfa"}},
		{"password", false, []string{"pwd"}},
		{"password", true, []string{"pwd", "otp", "mfa"}},
	} {
		if got := (store.Session{Method: c.method, SecondFactor: c.secondFactor}).AMR(); !slices.Equal(got, c.want) {
			t.Errorf("%s with second factor %t: got %v, want %v", c.method, c.secondFactor, got, c.want)
		}
	}
}

func TestDeviceSessionAMR(t *testing.T) {
	st := testdb.New(t)
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.NewUser{Email: "ada@example.com", Name: "Ada"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		code string
		amr  []string
	}{
		{"verified", []string{"hwk", "mfa"}},
		{"unverified", []string{"hwk"}},
	} {
		key := []byte(c.code)
		if err := st.CreateDeviceAuthorization(ctx, key, store.DeviceAuthorization{UserCode: c.code, ClientID: "test", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := st.DecideDeviceAuthorization(ctx, c.code, true, u.ID, "passkey", c.amr, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CreateDeviceSession(ctx, key, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := st.ListSessions(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 || !slices.ContainsFunc(sessions, func(s store.Session) bool { return slices.Equal(s.AMR(), []string{"hwk"}) }) || !slices.ContainsFunc(sessions, func(s store.Session) bool { return slices.Equal(s.AMR(), []string{"hwk", "mfa"}) }) {
		t.Fatalf("device session methods: %+v", sessions)
	}
}

func TestSessionLimitFor(t *testing.T) {
	s := store.Settings{SessionLimit: 4, SessionLimitGroups: []store.GroupSessionLimit{{GroupID: "grp_staff", Limit: 10}, {GroupID: "grp_kiosk", Limit: 1}}}
	for groups, want := range map[string]int{"": 4, "grp_other": 4, "grp_staff": 10, "grp_kiosk": 1, "grp_staff grp_kiosk": 1} {
		u := store.User{}
		for g := range strings.FieldsSeq(groups) {
			u.GroupIDs = append(u.GroupIDs, g)
		}
		if got := s.SessionLimitFor(u); got != want {
			t.Errorf("groups %q: limit %d, want %d", groups, got, want)
		}
	}
}

func TestStrongSignInAt(t *testing.T) {
	signedIn, confirmed := time.Now().Add(-time.Hour), time.Now()
	for _, c := range []struct {
		session store.Session
		want    time.Time
	}{
		{store.Session{Method: "passkey", CreatedAt: signedIn}, signedIn},
		{store.Session{Method: "security-key", CreatedAt: signedIn}, signedIn},
		{store.Session{Method: "recovery-codes", CreatedAt: signedIn}, signedIn},
		{store.Session{Method: "totp", CreatedAt: signedIn}, time.Time{}},
		{store.Session{Method: "password", SecondFactor: true, CreatedAt: signedIn}, time.Time{}},
		{store.Session{Method: "passkey", Client: "halo-cli", CreatedAt: signedIn}, time.Time{}},
		{store.Session{Method: "magic-link", CreatedAt: signedIn, ReauthenticatedAt: &confirmed}, confirmed},
	} {
		if got := c.session.StrongSignInAt(); !got.Equal(c.want) {
			t.Errorf("%s session: strong sign-in at %v, want %v", c.session.Method, got, c.want)
		}
	}
}
