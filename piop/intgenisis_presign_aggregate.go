package piop

import (
	"fmt"
	"sync"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/modarith"
)

type intGenISISPreSignWeightedKPoly struct {
	Limbs [][]uint64
}

type intGenISISPreSignAggregateDotPlan struct {
	K      *kf.Field
	Config *intGenISISPreSignSourceOnlyReplayConfig
	M      []intGenISISPreSignWeightedKPoly
	S      []intGenISISPreSignWeightedKPoly
	E      []intGenISISPreSignWeightedKPoly
	Public intGenISISPreSignWeightedKPoly
}

func newIntGenISISPreSignWeightedKPoly(theta, degree int) intGenISISPreSignWeightedKPoly {
	out := intGenISISPreSignWeightedKPoly{Limbs: make([][]uint64, theta)}
	for limb := range out.Limbs {
		out.Limbs[limb] = make([]uint64, degree+1)
	}
	return out
}

func evalIntGenISISPreSignWeightedKPoly(K *kf.Field, poly intGenISISPreSignWeightedKPoly, e kf.Elem) kf.Elem {
	if x, embedded := embeddedFqValue(K, e); embedded {
		out := K.Zero()
		for limb := 0; limb < K.Theta && limb < len(poly.Limbs); limb++ {
			out.Limb[limb] = evalPoly(poly.Limbs[limb], x, K.Q)
		}
		return out
	}
	out := K.Zero()
	coeff := K.Zero()
	degree := -1
	for limb := range poly.Limbs {
		if len(poly.Limbs[limb])-1 > degree {
			degree = len(poly.Limbs[limb]) - 1
		}
	}
	for d := degree; d >= 0; d-- {
		K.MulInto(&out, out, e)
		clear(coeff.Limb)
		for limb := 0; limb < K.Theta && limb < len(poly.Limbs); limb++ {
			if d < len(poly.Limbs[limb]) {
				coeff.Limb[limb] = poly.Limbs[limb][d] % K.Q
			}
		}
		K.AddInto(&out, out, coeff)
	}
	return out
}

func evalIntGenISISPreSignWeightedKPolyInto(K *kf.Field, dst *kf.Elem, poly intGenISISPreSignWeightedKPoly, e kf.Elem, coeff *kf.Elem) {
	if x, embedded := embeddedFqValue(K, e); embedded {
		K.ZeroInto(dst)
		for limb := 0; limb < K.Theta && limb < len(poly.Limbs); limb++ {
			dst.Limb[limb] = evalPoly(poly.Limbs[limb], x, K.Q)
		}
		return
	}
	K.ZeroInto(dst)
	degree := -1
	for limb := range poly.Limbs {
		if len(poly.Limbs[limb])-1 > degree {
			degree = len(poly.Limbs[limb]) - 1
		}
	}
	for d := degree; d >= 0; d-- {
		K.MulInto(dst, *dst, e)
		K.ZeroInto(coeff)
		for limb := 0; limb < K.Theta && limb < len(poly.Limbs); limb++ {
			if d < len(poly.Limbs[limb]) {
				coeff.Limb[limb] = poly.Limbs[limb][d] % K.Q
			}
		}
		K.AddInto(dst, *dst, *coeff)
	}
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) AggregateConstraintCount() int {
	if cfg == nil || cfg.Ring == nil {
		return 0
	}
	return cfg.Layout.CommitmentRows * int(cfg.Ring.N)
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) newAggregateDotPlanK(K *kf.Field, gamma []kScalar, requestedWorkers ...int) (*intGenISISPreSignAggregateDotPlan, error) {
	if cfg == nil || cfg.Ring == nil || cfg.Basis == nil || K == nil || K.Q != cfg.Ring.Modulus[0] {
		return nil, fmt.Errorf("invalid strict source-only aggregate-dot context")
	}
	if len(gamma) != cfg.AggregateConstraintCount() {
		return nil, fmt.Errorf("strict source-only aggregate gamma width=%d want %d", len(gamma), cfg.AggregateConstraintCount())
	}
	degree := len(cfg.Omega) - 1
	plan := &intGenISISPreSignAggregateDotPlan{
		K:      K,
		Config: cfg,
		M:      make([]intGenISISPreSignWeightedKPoly, cfg.Layout.ViewRowsPerPoly),
		S:      make([]intGenISISPreSignWeightedKPoly, cfg.Layout.ViewRowsPerPoly),
		E:      make([]intGenISISPreSignWeightedKPoly, cfg.Layout.ViewRowsPerPoly),
		Public: newIntGenISISPreSignWeightedKPoly(K.Theta, degree),
	}
	for block := 0; block < cfg.Layout.ViewRowsPerPoly; block++ {
		plan.M[block] = newIntGenISISPreSignWeightedKPoly(K.Theta, degree)
		plan.S[block] = newIntGenISISPreSignWeightedKPoly(K.Theta, degree)
		plan.E[block] = newIntGenISISPreSignWeightedKPoly(K.Theta, degree)
	}
	for index, challenge := range gamma {
		if len(challenge) != K.Theta {
			return nil, fmt.Errorf("strict source-only aggregate gamma[%d] limbs=%d want %d", index, len(challenge), K.Theta)
		}
	}
	workers := 1
	if len(requestedWorkers) > 1 {
		return nil, fmt.Errorf("strict source-only aggregate received multiple worker counts")
	}
	if len(requestedWorkers) == 1 && requestedWorkers[0] > 1 {
		workers = requestedWorkers[0]
	}
	type aggregatePlanJob struct {
		block  int
		limb   int
		public bool
	}
	jobs := make([]aggregatePlanJob, 0, (cfg.Layout.ViewRowsPerPoly+1)*K.Theta)
	for block := 0; block < cfg.Layout.ViewRowsPerPoly; block++ {
		for limb := 0; limb < K.Theta; limb++ {
			jobs = append(jobs, aggregatePlanJob{block: block, limb: limb})
		}
	}
	for limb := 0; limb < K.Theta; limb++ {
		jobs = append(jobs, aggregatePlanJob{limb: limb, public: true})
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}
	red := modarith.NewReducer64(K.Q)
	runJob := func(job aggregatePlanJob) {
		if job.public {
			cfg.fillAggregatePublicLimb(plan.Public.Limbs[job.limb], gamma, job.limb, red)
			return
		}
		cfg.fillAggregateSourceLimb(plan.M[job.block].Limbs[job.limb], plan.S[job.block].Limbs[job.limb], plan.E[job.block].Limbs[job.limb], gamma, job.block, job.limb, red)
	}
	if workers <= 1 {
		for _, job := range jobs {
			runJob(job)
		}
		return plan, nil
	}
	queue := make(chan aggregatePlanJob)
	var wg sync.WaitGroup
	wg.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wg.Done()
			for job := range queue {
				runJob(job)
			}
		}()
	}
	for _, job := range jobs {
		queue <- job
	}
	close(queue)
	wg.Wait()
	return plan, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) fillAggregateSourceLimb(mDst, sDst, eDst []uint64, gamma []kScalar, block, limb int, red modarith.Reducer64) {
	q := cfg.Ring.Modulus[0]
	for out := 0; out < cfg.Layout.CommitmentRows; out++ {
		for t := 0; t < int(cfg.Ring.N); t++ {
			g := gamma[out*int(cfg.Ring.N)+t][limb] % q
			if g == 0 {
				continue
			}
			factor := red.Reduce(cfg.Basis.BlockFactors[t][block])
			gf := red.MulReduced(g, factor)
			mScale := red.MulReduced(gf, red.Reduce(cfg.CM[out][t]))
			sScale := red.MulReduced(gf, red.Reduce(cfg.AS[out][t]))
			for degree, coefficient := range cfg.Basis.TransformH[t] {
				coefficient = red.Reduce(coefficient)
				if coefficient == 0 {
					continue
				}
				mDst[degree] = modAddReduced(mDst[degree], red.MulReduced(mScale, coefficient), q)
				sDst[degree] = modAddReduced(sDst[degree], red.MulReduced(sScale, coefficient), q)
				eDst[degree] = modAddReduced(eDst[degree], red.MulReduced(gf, coefficient), q)
			}
		}
	}
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) fillAggregatePublicLimb(dst []uint64, gamma []kScalar, limb int, red modarith.Reducer64) {
	q := cfg.Ring.Modulus[0]
	for out := 0; out < cfg.Layout.CommitmentRows; out++ {
		for t := 0; t < int(cfg.Ring.N); t++ {
			g := gamma[out*int(cfg.Ring.N)+t][limb] % q
			scale := red.MulReduced(g, red.Reduce(cfg.Com[out][t]))
			if scale == 0 {
				continue
			}
			for degree, coefficient := range cfg.Basis.LagrangeBasis[t%len(cfg.Omega)] {
				coefficient = red.Reduce(coefficient)
				if coefficient != 0 {
					dst[degree] = modAddReduced(dst[degree], red.MulReduced(scale, coefficient), q)
				}
			}
		}
	}
}

func (plan *intGenISISPreSignAggregateDotPlan) sourceValuesK(rows []kf.Elem, kind byte) ([]kf.Elem, error) {
	if plan == nil || plan.K == nil || plan.Config == nil {
		return nil, fmt.Errorf("nil strict source-only aggregate-dot plan")
	}
	cfg := plan.Config
	values := make([]kf.Elem, cfg.Layout.ViewRowsPerPoly)
	for block := range values {
		var err error
		switch kind {
		case 'm':
			values[block], err = cfg.sourceValueK(plan.K, rows, cfg.Layout.MCarrierStart, cfg.Layout.MCompressedSourceRows, block)
		case 's':
			values[block], err = cfg.sourceValueK(plan.K, rows, cfg.Layout.SCarrierStart, cfg.Layout.SCompressedSourceRows, block)
		case 'e':
			values[block], err = cfg.sourceValueK(plan.K, rows, cfg.Layout.ECarrierStart, cfg.Layout.ECompressedSourceRows, block)
		default:
			return nil, fmt.Errorf("unknown source kind %q", kind)
		}
		if err != nil {
			return nil, err
		}
	}
	return values, nil
}

func (plan *intGenISISPreSignAggregateDotPlan) sourceValuesKInto(values []kf.Elem, rows []kf.Elem, kind byte) error {
	if plan == nil || plan.K == nil || plan.Config == nil {
		return fmt.Errorf("nil strict source-only aggregate-dot plan")
	}
	cfg := plan.Config
	if len(values) != cfg.Layout.ViewRowsPerPoly {
		return fmt.Errorf("strict source-only aggregate source destination=%d want %d", len(values), cfg.Layout.ViewRowsPerPoly)
	}
	for block := range values {
		var err error
		switch kind {
		case 'm':
			err = cfg.sourceValueKInto(plan.K, &values[block], rows, cfg.Layout.MCarrierStart, cfg.Layout.MCompressedSourceRows, block)
		case 's':
			err = cfg.sourceValueKInto(plan.K, &values[block], rows, cfg.Layout.SCarrierStart, cfg.Layout.SCompressedSourceRows, block)
		case 'e':
			err = cfg.sourceValueKInto(plan.K, &values[block], rows, cfg.Layout.ECarrierStart, cfg.Layout.ECompressedSourceRows, block)
		default:
			return fmt.Errorf("unknown source kind %q", kind)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type intGenISISPreSignAggregateDotScratch struct {
	m, s, e []kf.Elem
	weight  kf.Elem
	term    kf.Elem
	coeff   kf.Elem
	public  kf.Elem
}

func newIntGenISISPreSignAggregateDotScratch(K *kf.Field, blocks int) *intGenISISPreSignAggregateDotScratch {
	values := makeKElementBuffer(3*blocks+4, K.Theta)
	return &intGenISISPreSignAggregateDotScratch{
		m: values[:blocks], s: values[blocks : 2*blocks], e: values[2*blocks : 3*blocks],
		weight: values[3*blocks], term: values[3*blocks+1], coeff: values[3*blocks+2], public: values[3*blocks+3],
	}
}

func (plan *intGenISISPreSignAggregateDotPlan) EvalInto(dst *kf.Elem, e kf.Elem, rows []kf.Elem, scratch *intGenISISPreSignAggregateDotScratch) error {
	if plan == nil || plan.K == nil || plan.Config == nil || scratch == nil {
		return fmt.Errorf("nil strict source-only aggregate-dot Into plan")
	}
	if len(rows) < plan.Config.Layout.WitnessRows() {
		return fmt.Errorf("strict source-only aggregate-dot rows=%d want at least %d", len(rows), plan.Config.Layout.WitnessRows())
	}
	if err := plan.sourceValuesKInto(scratch.m, rows, 'm'); err != nil {
		return err
	}
	if err := plan.sourceValuesKInto(scratch.s, rows, 's'); err != nil {
		return err
	}
	if err := plan.sourceValuesKInto(scratch.e, rows, 'e'); err != nil {
		return err
	}
	plan.K.ZeroInto(dst)
	for block := 0; block < plan.Config.Layout.ViewRowsPerPoly; block++ {
		evalIntGenISISPreSignWeightedKPolyInto(plan.K, &scratch.weight, plan.M[block], e, &scratch.coeff)
		plan.K.MulInto(&scratch.term, scratch.weight, scratch.m[block])
		plan.K.AddInto(dst, *dst, scratch.term)
		evalIntGenISISPreSignWeightedKPolyInto(plan.K, &scratch.weight, plan.S[block], e, &scratch.coeff)
		plan.K.MulInto(&scratch.term, scratch.weight, scratch.s[block])
		plan.K.AddInto(dst, *dst, scratch.term)
		evalIntGenISISPreSignWeightedKPolyInto(plan.K, &scratch.weight, plan.E[block], e, &scratch.coeff)
		plan.K.MulInto(&scratch.term, scratch.weight, scratch.e[block])
		plan.K.AddInto(dst, *dst, scratch.term)
	}
	evalIntGenISISPreSignWeightedKPolyInto(plan.K, &scratch.public, plan.Public, e, &scratch.coeff)
	plan.K.SubInto(dst, *dst, scratch.public)
	return nil
}

func (plan *intGenISISPreSignAggregateDotPlan) Eval(e kf.Elem, rows []kf.Elem) (kf.Elem, error) {
	if plan == nil || plan.K == nil || plan.Config == nil {
		return kf.Elem{}, fmt.Errorf("nil strict source-only aggregate-dot plan")
	}
	if len(rows) < plan.Config.Layout.WitnessRows() {
		return kf.Elem{}, fmt.Errorf("strict source-only aggregate-dot rows=%d want at least %d", len(rows), plan.Config.Layout.WitnessRows())
	}
	m, err := plan.sourceValuesK(rows, 'm')
	if err != nil {
		return kf.Elem{}, err
	}
	s, err := plan.sourceValuesK(rows, 's')
	if err != nil {
		return kf.Elem{}, err
	}
	errValues, err := plan.sourceValuesK(rows, 'e')
	if err != nil {
		return kf.Elem{}, err
	}
	result := plan.K.Zero()
	term := plan.K.Zero()
	for block := 0; block < plan.Config.Layout.ViewRowsPerPoly; block++ {
		weight := evalIntGenISISPreSignWeightedKPoly(plan.K, plan.M[block], e)
		plan.K.MulInto(&term, weight, m[block])
		plan.K.AddInto(&result, result, term)
		weight = evalIntGenISISPreSignWeightedKPoly(plan.K, plan.S[block], e)
		plan.K.MulInto(&term, weight, s[block])
		plan.K.AddInto(&result, result, term)
		weight = evalIntGenISISPreSignWeightedKPoly(plan.K, plan.E[block], e)
		plan.K.MulInto(&term, weight, errValues[block])
		plan.K.AddInto(&result, result, term)
	}
	public := evalIntGenISISPreSignWeightedKPoly(plan.K, plan.Public, e)
	plan.K.SubInto(&result, result, public)
	return result, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) AggregateDotFactoryK(K *kf.Field, execution ...ExecutionPolicy) (kAggregateDotFactory, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only aggregate-dot config")
	}
	if len(execution) > 1 {
		return nil, fmt.Errorf("multiple execution policies supplied")
	}
	workers := 1
	if len(execution) == 1 {
		if err := execution[0].Validate(); err != nil {
			return nil, err
		}
		workers = execution[0].issuancePlanWorkerCount()
	}
	return func(gamma []kScalar) (kAggregateDotEvaluator, error) {
		plan, err := cfg.newAggregateDotPlanK(K, gamma, workers)
		if err != nil {
			return nil, err
		}
		return plan.Eval, nil
	}, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) AggregateDotIntoFactoryK(K *kf.Field, execution ...ExecutionPolicy) (semanticKAggregateDotFactoryInto, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only aggregate-dot Into config")
	}
	if len(execution) > 1 {
		return nil, fmt.Errorf("multiple execution policies supplied")
	}
	workers := 1
	if len(execution) == 1 {
		if err := execution[0].Validate(); err != nil {
			return nil, err
		}
		workers = execution[0].issuancePlanWorkerCount()
	}
	return func(gamma []kScalar) (*semanticKAggregateDotInto, error) {
		plan, err := cfg.newAggregateDotPlanK(K, gamma, workers)
		if err != nil {
			return nil, err
		}
		return &semanticKAggregateDotInto{
			NewScratch: func() any {
				return newIntGenISISPreSignAggregateDotScratch(K, cfg.Layout.ViewRowsPerPoly)
			},
			EvalInto: func(dst *kf.Elem, e kf.Elem, rows []kf.Elem, raw any) error {
				scratch, ok := raw.(*intGenISISPreSignAggregateDotScratch)
				if !ok {
					return fmt.Errorf("strict source-only aggregate-dot scratch type %T", raw)
				}
				return plan.EvalInto(dst, e, rows, scratch)
			},
		}, nil
	}, nil
}
