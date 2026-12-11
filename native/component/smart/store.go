package smart

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/bbolt"
)

var smartStatsBucket = []byte("smart_stats")

const statsSchemaVersion = 1

type persistedNode struct {
	Version       int       `json:"v"`
	AlphaShort    float64   `json:"as"`
	BetaShort     float64   `json:"bs"`
	AlphaLong     float64   `json:"al"`
	BetaLong      float64   `json:"bl"`
	RTTEWMA       float64   `json:"rtt"`
	JitterEWMA    float64   `json:"jit"`
	HasRTT        bool      `json:"has_rtt"`
	UpdatedAt     time.Time `json:"updated"`
	LastProbeNano int64     `json:"last_probe"`
}

func groupKeyPrefix(groupName string) []byte {
	prefix := make([]byte, len(groupName)+1)
	copy(prefix, groupName)
	prefix[len(groupName)] = 0
	return prefix
}

// LoadGroup loads persisted stats for groupName from db, skipping malformed or legacy records.
func LoadGroup(db *bbolt.DB, groupName string) map[string]*NodeStats {
	if db == nil || groupName == "" {
		return nil
	}
	out := make(map[string]*NodeStats)
	prefix := groupKeyPrefix(groupName)

	_ = db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(smartStatsBucket)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			nodeName := string(k[len(prefix):])
			if nodeName == "" {
				continue
			}
			var rec persistedNode
			if err := json.Unmarshal(v, &rec); err != nil || rec.Version != statsSchemaVersion {
				continue
			}
			out[nodeName] = &NodeStats{
				AlphaShort:    rec.AlphaShort,
				BetaShort:     rec.BetaShort,
				AlphaLong:     rec.AlphaLong,
				BetaLong:      rec.BetaLong,
				RTTEWMA:       rec.RTTEWMA,
				JitterEWMA:    rec.JitterEWMA,
				HasRTT:        rec.HasRTT,
				UpdatedAt:     rec.UpdatedAt,
				LastProbeNano: rec.LastProbeNano,
			}
		}
		return nil
	})
	return out
}

// SaveGroup persists groupName's node stats in a single transaction, pruning stale keys for the group.
func SaveGroup(db *bbolt.DB, groupName string, stats map[string]*NodeStats) error {
	if db == nil || groupName == "" {
		return nil
	}
	prefix := groupKeyPrefix(groupName)

	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(smartStatsBucket)
		if err != nil {
			return err
		}

		c := b.Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			nodeName := string(k[len(prefix):])
			if _, keep := stats[nodeName]; !keep {
				if err := b.Delete(k); err != nil {
					return err
				}
			}
		}

		for nodeName, st := range stats {
			if nodeName == "" || st == nil {
				continue
			}
			rec := persistedNode{
				Version:       statsSchemaVersion,
				AlphaShort:    st.AlphaShort,
				BetaShort:     st.BetaShort,
				AlphaLong:     st.AlphaLong,
				BetaLong:      st.BetaLong,
				RTTEWMA:       st.RTTEWMA,
				JitterEWMA:    st.JitterEWMA,
				HasRTT:        st.HasRTT,
				UpdatedAt:     st.UpdatedAt,
				LastProbeNano: st.LastProbeNano,
			}
			data, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			key := make([]byte, len(prefix)+len(nodeName))
			copy(key, prefix)
			copy(key[len(prefix):], nodeName)
			if err := b.Put(key, data); err != nil {
				return err
			}
		}
		return nil
	})
}

// FlushAll deletes the smart_stats bucket from db if present.
func FlushAll(db *bbolt.DB) error {
	if db == nil {
		return nil
	}
	err := db.Update(func(tx *bbolt.Tx) error {
		return tx.DeleteBucket(smartStatsBucket)
	})
	if errors.Is(err, bbolt.ErrBucketNotFound) {
		return nil
	}
	return err
}
