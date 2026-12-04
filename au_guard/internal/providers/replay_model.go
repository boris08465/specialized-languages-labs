package providers

import "context"

// ReplayModel returns a prepared response without network calls or generation.
type ReplayModel struct {
	response Response
}

func NewReplayModel(response Response) ReplayModel {
	return ReplayModel{response: response}
}

func (m ReplayModel) Complete(ctx context.Context, _ Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	return m.response, nil
}

var _ Model = ReplayModel{}
