package idle

import (
	"context"
	"fmt"
	"strings"

	"github.com/vhco-pro/dcv-session-agent/internal/imds"
)

// Runner runs a command (same shape as session.Runner) so Stop can shell out to
// the AWS CLI without pulling in the AWS SDK.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// StopSelf returns a Stop function that stops the current EC2 instance: it reads
// the instance id + region from IMDSv2 and runs `aws ec2 stop-instances`. The
// instance role must allow ec2:StopInstances on itself (as in v1, NF/F-11).
func StopSelf(run Runner) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		id, region, err := imds.Instance(ctx)
		if err != nil {
			return fmt.Errorf("imds: %w", err)
		}
		out, err := run(ctx, "aws", "ec2", "stop-instances", "--instance-ids", id, "--region", region)
		if err != nil {
			return fmt.Errorf("stop-instances %s: %w (%s)", id, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}
