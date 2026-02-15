package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/rs/zerolog/log"

	"github.com/deshneni-akhil/waf-prism/internal/analytics"
	pb "github.com/deshneni-akhil/waf-prism/internal/analytics/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type WSHandler struct {
	grpcAddr string
}

func NewWSHandler(grpcAddr string) *WSHandler {
	return &WSHandler{grpcAddr: grpcAddr}
}

func (h *WSHandler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: []string{"*"},
	})
	if err != nil {
		log.Error().Err(err).Msg("websocket accept failed")
		return
	}
	defer conn.CloseNow()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Connect to gRPC analytics service
	grpcConn, err := grpc.NewClient(h.grpcAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Error().Err(err).Msg("failed to connect to gRPC")
		conn.Close(websocket.StatusInternalError, "gRPC connection failed")
		return
	}
	defer grpcConn.Close()

	client := pb.NewSecurityAnalyticsClient(grpcConn)
	stream, err := client.StreamEvents(ctx, &pb.EventStreamRequest{})
	if err != nil {
		log.Error().Err(err).Msg("failed to start event stream")
		conn.Close(websocket.StatusInternalError, "stream failed")
		return
	}

	// Ping/pong keepalive
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := conn.Ping(ctx); err != nil {
					cancel()
					return
				}
			}
		}
	}()

	for {
		pbEvent, err := stream.Recv()
		if err != nil {
			log.Debug().Err(err).Msg("event stream ended")
			break
		}

		event := analytics.SecurityEvent{
			EventID:    pbEvent.EventId,
			Timestamp:  pbEvent.Timestamp,
			SourceIP:   pbEvent.SourceIp,
			TargetPath: pbEvent.TargetPath,
			Method:     pbEvent.Method,
			RuleID:     pbEvent.RuleId,
			RuleName:   pbEvent.RuleName,
			Action:     pbEvent.Action,
			JA4:        pbEvent.Ja4Fingerprint,
			Latency:    pbEvent.LatencyMs,
			StatusCode: int(pbEvent.StatusCode),
			Metadata:   pbEvent.Metadata,
		}

		data, err := json.Marshal(event)
		if err != nil {
			continue
		}

		if err := conn.Write(ctx, websocket.MessageText, data); err != nil {
			log.Debug().Err(err).Msg("websocket write failed")
			break
		}
	}

	conn.Close(websocket.StatusNormalClosure, "")
}

func (h *WSHandler) HandleMetrics(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: []string{"*"},
	})
	if err != nil {
		log.Error().Err(err).Msg("websocket accept failed")
		return
	}
	defer conn.CloseNow()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	grpcConn, err := grpc.NewClient(h.grpcAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Error().Err(err).Msg("failed to connect to gRPC")
		conn.Close(websocket.StatusInternalError, "gRPC connection failed")
		return
	}
	defer grpcConn.Close()

	client := pb.NewSecurityAnalyticsClient(grpcConn)
	stream, err := client.StreamMetrics(ctx, &pb.MetricsStreamRequest{IntervalSeconds: 1})
	if err != nil {
		log.Error().Err(err).Msg("failed to start metrics stream")
		conn.Close(websocket.StatusInternalError, "stream failed")
		return
	}

	// Ping/pong keepalive
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := conn.Ping(ctx); err != nil {
					cancel()
					return
				}
			}
		}
	}()

	for {
		pbSnapshot, err := stream.Recv()
		if err != nil {
			log.Debug().Err(err).Msg("metrics stream ended")
			break
		}

		snapshot := analytics.MetricsSnapshot{
			Timestamp:      pbSnapshot.Timestamp,
			RequestsPerSec: pbSnapshot.RequestsPerSecond,
			BlockedPerSec:  pbSnapshot.BlockedPerSecond,
			AvgLatencyMs:   pbSnapshot.AvgLatencyMs,
			TopRules:       pbSnapshot.TopRules,
			TopSourceIPs:   pbSnapshot.TopSourceIps,
			TotalRequests:  pbSnapshot.TotalRequests,
			TotalBlocked:   pbSnapshot.TotalBlocked,
		}

		data, err := json.Marshal(snapshot)
		if err != nil {
			continue
		}

		if err := conn.Write(ctx, websocket.MessageText, data); err != nil {
			log.Debug().Err(err).Msg("websocket write failed")
			break
		}
	}

	conn.Close(websocket.StatusNormalClosure, "")
}
