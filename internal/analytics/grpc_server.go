package analytics

import (
	"net"
	"time"

	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	pb "github.com/deshneni-akhil/waf-prism/internal/analytics/proto"
)

type GRPCServer struct {
	pb.UnimplementedSecurityAnalyticsServer
	aggregator *Aggregator
	collector  *EventCollector
}

func NewGRPCServer(aggregator *Aggregator, collector *EventCollector) *GRPCServer {
	return &GRPCServer{
		aggregator: aggregator,
		collector:  collector,
	}
}

func (s *GRPCServer) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	srv := grpc.NewServer()
	pb.RegisterSecurityAnalyticsServer(srv, s)
	reflection.Register(srv)

	log.Info().Str("addr", addr).Msg("gRPC analytics server starting")
	return srv.Serve(ln)
}

func (s *GRPCServer) StreamEvents(req *pb.EventStreamRequest, stream pb.SecurityAnalytics_StreamEventsServer) error {
	ch := s.aggregator.SubscribeEvents()
	defer s.aggregator.UnsubscribeEvents(ch)

	// Rate limit: max 50 events per second
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case event := <-ch:
			// Apply filters
			if req.FilterAction != "" && event.Action != req.FilterAction {
				continue
			}
			if req.FilterIp != "" && event.SourceIP != req.FilterIp {
				continue
			}

			<-ticker.C // rate limit

			pbEvent := &pb.SecurityEvent{
				EventId:        event.EventID,
				Timestamp:      event.Timestamp,
				SourceIp:       event.SourceIP,
				TargetPath:     event.TargetPath,
				Method:         event.Method,
				RuleId:         event.RuleID,
				RuleName:       event.RuleName,
				Action:         event.Action,
				Ja4Fingerprint: event.JA4,
				LatencyMs:      event.Latency,
				StatusCode:     int32(event.StatusCode),
				Metadata:       event.Metadata,
			}
			if err := stream.Send(pbEvent); err != nil {
				return err
			}
		}
	}
}

func (s *GRPCServer) StreamMetrics(req *pb.MetricsStreamRequest, stream pb.SecurityAnalytics_StreamMetricsServer) error {
	ch := s.aggregator.SubscribeMetrics()
	defer s.aggregator.UnsubscribeMetrics(ch)

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case snapshot := <-ch:
			pbSnapshot := &pb.MetricsSnapshot{
				Timestamp:        snapshot.Timestamp,
				RequestsPerSecond: snapshot.RequestsPerSec,
				BlockedPerSecond: snapshot.BlockedPerSec,
				AvgLatencyMs:     snapshot.AvgLatencyMs,
				TopRules:         snapshot.TopRules,
				TopSourceIps:     snapshot.TopSourceIPs,
				TotalRequests:    snapshot.TotalRequests,
				TotalBlocked:     snapshot.TotalBlocked,
			}
			if err := stream.Send(pbSnapshot); err != nil {
				return err
			}
		}
	}
}
