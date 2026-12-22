package cache

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"aws-infra-auditor/internal/finding"

	"github.com/redis/go-redis/v9"
)

const ttl = 30 * time.Minute

type Redis struct {
	c      *redis.Client
	prefix string
}

func New(url, scope string) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, errors.New("invalid REDIS_URL: use redis://[user:password@]host:port[/db]")
	}
	return &Redis{c: redis.NewClient(opt), prefix: "auditor:" + scope + ":"}, nil
}

func (r *Redis) Close() error { return r.c.Close() }

func (r *Redis) Get(ctx context.Context, key string) (finding.Report, bool) {
	var rep finding.Report
	b, err := r.c.Get(ctx, r.prefix+key).Bytes()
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
	return rep, true
}

func (r *Redis) Set(ctx context.Context, key string, rep finding.Report) {
	b, err := json.Marshal(rep)
	if err == nil {
		err = r.c.Set(ctx, r.prefix+key, b, ttl).Err()
	}
	if err != nil {
		log.Printf("cache write failed: %v", err)
	}
}

func (r *Redis) Clear(ctx context.Context) error {
	it := r.c.Scan(ctx, 0, r.prefix+"*", 100).Iterator()
	for it.Next(ctx) {
		if err := r.c.Del(ctx, it.Val()).Err(); err != nil {
			return err
		}
	}
	return it.Err()
}
