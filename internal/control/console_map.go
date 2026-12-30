package control

import (
	_ "embed"
	"encoding/json"
	"math"
)

//go:embed console_world.json
var worldJSON []byte

type countryShape struct {
	Code, Name, Path string
	Count, Level     int
}

var worldShapes = func() []countryShape {
	var shapes []countryShape
	if err := json.Unmarshal(worldJSON, &shapes); err != nil {
		panic(err)
	}
	return shapes
}()

func countryMap(ranks []rankRow) []countryShape {
	counts := make(map[string]int, len(ranks))
	for _, row := range ranks {
		counts[row.Name] = row.Count
	}
	var peak int
	for _, shape := range worldShapes {
		peak = max(peak, counts[shape.Code])
	}
	shapes := make([]countryShape, len(worldShapes))
	for i, shape := range worldShapes {
		shape.Count = counts[shape.Code]
		if shape.Count > 0 {
			shape.Level = int(math.Ceil(4 * math.Sqrt(float64(shape.Count)/float64(peak))))
		}
		shapes[i] = shape
	}
	return shapes
}
