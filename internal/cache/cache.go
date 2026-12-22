package cache

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"aws-infra-auditor/internal/finding"

	"github.com/redis/go-redis/v9"
)

const ttl = 30 * time.Minute

type Service struct {
	c      *redis.Client
	prefix string
}

func FromEnv(scope string) (*Service, error) {
	url := os.Getenv("REDIS_URL")
	if url == "" {
		return nil, nil
	}
	return New(url, scope)
}

func New(url, scope string) (*Service, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, errors.New("invalid REDIS_URL: use redis://[user:password@]host:port[/db]")
	}
	return &Service{c: redis.NewClient(opt), prefix: "auditor:" + scope + ":"}, nil
}

func Key(account, userID string, regions, tags []string) string {
	principal, _, _ := strings.Cut(userID, ":")
	b, _ := json.Marshal([]any{account, principal,
		slices.Sorted(slices.Values(regions)), slices.Sorted(slices.Values(tags))})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	return s.c.Close()
}

func (s *Service) Get(ctx context.Context, key string) (finding.Report, bool) {
	var rep finding.Report
	if s == nil {
		return rep, false
	}
	b, err := s.c.Get(ctx, s.prefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return rep, false
	}
	if err == nil {
		err = json.Unmarshal(b, &rep)
	}
	if err != nil {
		log.Printf("cache read failed, scanning AWS: %v", err)
		return finding.Report{}, false
	}
	rep.Cached = true
	return rep, true
}

func (s *Service) Set(ctx context.Context, key string, rep finding.Report) {
	if s == nil || len(rep.Errors) > 0 {
		return
	}
	b, err := json.Marshal(rep)
	if err == nil {
		err = s.c.Set(ctx, s.prefix+key, b, ttl).Err()
	}
	if err != nil {
		log.Printf("cache write failed: %v", err)
	}
}

func (s *Service) Clear(ctx context.Context) error {
	if s == nil {
		return errors.New("REDIS_URL is not set")
	}
	it := s.c.Scan(ctx, 0, s.prefix+"*", 100).Iterator()
	for it.Next(ctx) {
		if err := s.c.Del(ctx, it.Val()).Err(); err != nil {
			return err
		}
	}
	return it.Err()
}
