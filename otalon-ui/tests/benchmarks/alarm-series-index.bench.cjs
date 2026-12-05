'use strict'

const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { performance } = require('node:perf_hooks')
const ts = require(require.resolve('typescript', { paths: [__dirname, process.cwd()] }))
const { isDeepStrictEqual } = require('node:util')

const ROOT = path.resolve(__dirname, '../..')
const SEED = 0xc5a17e5d
const GROUP_COUNT = 20000
const MEMBERS_PER_GROUP = 10
const TOTAL_QUERIES = 5000
const SOURCE_PATHS = [
  'app/utils/uci.ts',
  'app/utils/alarm-series-index.ts',
  'app/utils/alarm-badge.ts',
]
const SCALING_GROUP_COUNTS = [10000, 20000, 40000]
const SCALING_GROUP_ORDINALS = [17, 251, 1021, 2047, 4093, 5003, 7777, 9999]

const sourceBefore = new Map(SOURCE_PATHS.map((relativePath) => [
  relativePath,
  fs.readFileSync(path.join(ROOT, relativePath)),
]))

function loadTranspiled(relativePath, localModules = {}) {
  if (!SOURCE_PATHS.includes(relativePath)) throw new Error('Unexpected TypeScript input path')
  const filename = path.join(ROOT, relativePath)
  const source = sourceBefore.get(relativePath).toString('utf8')
  const output = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
    fileName: filename,
  }).outputText
  const module = { exports: {} }
  const localRequire = (request) => {
    if (Object.hasOwn(localModules, request)) return localModules[request]
    throw new Error(`Unexpected in-memory import from ${relativePath}`)
  }
  const evaluate = new Function('exports', 'require', 'module', '__filename', '__dirname', output)
  evaluate(module.exports, localRequire, module, filename, path.dirname(filename))
  return module.exports
}

const uci = loadTranspiled('app/utils/uci.ts')
const realMatcher = uci.matchesPortCollapseSibling
let observedIndex = { calls: 0, matched: 0, unmatched: 0 }
let observedSlow = { calls: 0, matched: 0, unmatched: 0 }

function countedIndexMatcher(left, right) {
  observedIndex.calls += 1
  const matched = realMatcher(left, right)
  if (matched) observedIndex.matched += 1
  else observedIndex.unmatched += 1
  return matched
}

function countedSlowMatcher(left, right) {
  observedSlow.calls += 1
  const matched = realMatcher(left, right)
  if (matched) observedSlow.matched += 1
  else observedSlow.unmatched += 1
  return matched
}

const indexExports = loadTranspiled('app/utils/alarm-series-index.ts', {
  '~/utils/uci': {
    ...uci,
    matchesPortCollapseSibling: countedIndexMatcher,
  },
})
const badgeExports = loadTranspiled('app/utils/alarm-badge.ts', {
  '~/utils/uci': {
    ...uci,
    matchesPortCollapseSibling: countedSlowMatcher,
  },
})
const { AlarmSeriesGroupIndex, OrderedAlarmSeriesIndex } = indexExports
const { getGroupsForSeries } = badgeExports

function resetIndexCounts() {
  observedIndex = { calls: 0, matched: 0, unmatched: 0 }
}

function resetSlowCounts() {
  observedSlow = { calls: 0, matched: 0, unmatched: 0 }
}

function seededRandom(seed) {
  let state = seed >>> 0
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0
    return state
  }
}

function macFromNumber(value) {
  return Array.from({ length: 6 }, (_, index) =>
    ((BigInt(value) >> BigInt((5 - index) * 8)) & 0xffn).toString(16).padStart(2, '0'),
  ).join(':')
}

function ipv4FromPair(secondOctet, ordinal) {
  return `10.${secondOctet}.${(ordinal >> 8) & 0xff}.${ordinal & 0xff}`
}

function buildGroup(groupOrdinal, seed) {
  const random = seededRandom((seed ^ Math.imul(groupOrdinal + 1, 0x9e3779b1)) >>> 0)
  const sourceMac = macFromNumber(0x020000000000n + BigInt(groupOrdinal * 2))
  const destinationMac = macFromNumber(0x020000000000n + BigInt(groupOrdinal * 2 + 1))
  const sourceIp = ipv4FromPair(20, groupOrdinal)
  const destinationIp = ipv4FromPair(21, groupOrdinal)
  const vlan = `vlan-${random() % 8}`
  const ipProtocol = random() % 2 === 0 ? 'IPv4' : 'IPv6'
  const stack = `Ethernet:${ipProtocol}:${random() % 2 === 0 ? 'UDP' : 'TCP'}`
  const sourcePortSeed = random() % 50000
  const destinationPortSeed = random() % 50000
  const buildUci = (srcMac, dstMac, srcIp, dstIp, srcPort, dstPort) => [
    srcMac,
    dstMac,
    vlan,
    ipProtocol,
    srcIp,
    dstIp,
    String(srcPort),
    String(dstPort),
    stack,
  ].join('/')

  const series_ids = []
  for (let memberOrdinal = 0; memberOrdinal < 8; memberOrdinal += 1) {
    const sourcePort = 10000 + ((sourcePortSeed + memberOrdinal * 7919) % 50000)
    const destinationPort = 10000 + ((destinationPortSeed + memberOrdinal * 15401) % 50000)
    series_ids.push(buildUci(sourceMac, destinationMac, sourceIp, destinationIp, sourcePort, destinationPort))
  }

  const reverseSourcePort = 61000 + (groupOrdinal % 4000)
  const reverseDestinationPort = 1 + (groupOrdinal % 999)
  const negativeSourceMac = macFromNumber(0x0a0000000000n + BigInt(groupOrdinal * 2))
  const negativeDestinationMac = macFromNumber(0x0a0000000000n + BigInt(groupOrdinal * 2 + 1))
  series_ids.push(buildUci(
    destinationMac,
    negativeSourceMac,
    destinationIp,
    sourceIp,
    reverseSourcePort,
    reverseDestinationPort,
  ))
  series_ids.push(buildUci(
    negativeDestinationMac,
    sourceMac,
    destinationIp,
    sourceIp,
    reverseSourcePort + 1,
    reverseDestinationPort + 1,
  ))

  return { id: `synthetic-group-${groupOrdinal}`, series_ids }
}

function buildGroups(count, seed) {
  return Array.from({ length: count }, (_, groupOrdinal) => buildGroup(groupOrdinal, seed))
}

function shuffled(values, random) {
  const result = [...values]
  for (let index = result.length - 1; index > 0; index -= 1) {
    const swapIndex = random() % (index + 1)
    ;[result[index], result[swapIndex]] = [result[swapIndex], result[index]]
  }
  return result
}

function buildDistributedQueries(groups, seed) {
  const random = seededRandom((seed ^ 0x51f15e5d) >>> 0)
  const groupOrdinals = shuffled(Array.from({ length: groups.length }, (_, index) => index), random)
    .slice(0, TOTAL_QUERIES)
  return groupOrdinals.map((groupOrdinal) => {
    const group = groups[groupOrdinal]
    assert.ok(group, 'distributed query group exists')
    const memberOrdinal = 1 + (random() % 7)
    const query = group.series_ids[memberOrdinal]
    assert.ok(query, 'distributed query member exists')
    return query
  })
}

function projectionHash(groups, queries = []) {
  const hash = crypto.createHash('sha256')
  for (const group of groups) {
    hash.update(JSON.stringify([group.id, group.series_ids]))
    hash.update('\n')
  }
  for (const query of queries) {
    hash.update(query)
    hash.update('\n')
  }
  return hash.digest('hex')
}

function fingerprint(value) {
  return crypto.createHash('sha256').update(value).digest('hex')
}

function milliseconds(start) {
  return Number((performance.now() - start).toFixed(3))
}

function projectIndexed(matches) {
  return matches.map(({ groupOrdinal, memberId, memberOrdinal }) => ({
    groupOrdinal,
    memberId,
    memberOrdinal,
  }))
}

function buildSlowProjection(groups, query, groupOrdinalByReference) {
  const matchedGroups = getGroupsForSeries(groups, [query])
  const projection = []
  let previousOrdinal = -1
  for (const group of matchedGroups) {
    const groupOrdinal = groupOrdinalByReference.get(group)
    assert.ok(groupOrdinal !== undefined, 'slow helper returned a source group')
    assert.ok(groupOrdinal > previousOrdinal, 'slow helper preserved source group order')
    previousOrdinal = groupOrdinal
    let memberOrdinal = -1
    for (let index = 0; index < group.series_ids.length; index += 1) {
      const memberId = group.series_ids[index]
      if (countedSlowMatcher(memberId, query)) {
        memberOrdinal = index
        projection.push({ groupOrdinal, memberId, memberOrdinal })
        break
      }
    }
    assert.ok(memberOrdinal >= 0, 'slow helper group has a first matching member')
  }
  return projection
}

function createGroupOrdinalMap(groups) {
  return new Map(groups.map((group, groupOrdinal) => [group, groupOrdinal]))
}

function makeSection(name) {
  return {
    name,
    errors: [],
    equalityChecks: 0,
    equalQueries: 0,
  }
}

function recordError(section, check, queryIndex) {
  const error = { check }
  if (queryIndex !== undefined) error.queryIndex = queryIndex
  section.errors.push(error)
}

function parseArguments(argv) {
  const parsed = {
    section: 'all',
    queryStart: 0,
    queryCount: TOTAL_QUERIES,
    explicitQueryRange: false,
  }
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index]
    if (flag === '--section') {
      if (parsed.section !== 'all' || index + 1 >= argv.length) throw new Error('Invalid --section arguments')
      parsed.section = argv[++index]
      if (!['all', 'distributed', 'scaling', 'worst-case'].includes(parsed.section)) {
        throw new Error('Invalid --section value')
      }
    } else if (flag === '--query-start' || flag === '--query-count') {
      if (index + 1 >= argv.length) throw new Error(`Missing value for ${flag}`)
      const value = argv[++index]
      if (!/^(0|[1-9][0-9]*)$/.test(value)) throw new Error(`Invalid integer for ${flag}`)
      const number = Number(value)
      if (!Number.isSafeInteger(number)) throw new Error(`Unsafe integer for ${flag}`)
      parsed.explicitQueryRange = true
      if (flag === '--query-start') parsed.queryStart = number
      else parsed.queryCount = number
    } else {
      throw new Error('Unknown benchmark argument')
    }
  }
  if (parsed.queryCount < 1 || parsed.queryStart + parsed.queryCount > TOTAL_QUERIES) {
    throw new Error('Query range is outside the fixed workload')
  }
  if (parsed.section !== 'all' && parsed.section !== 'distributed' && parsed.explicitQueryRange) {
    throw new Error('Query range flags apply only to distributed runs')
  }
  return parsed
}

function runOrientationAudit() {
  const forward = '02:00:00:00:00:01/04:00:00:00:00:02/vlan-a/IPv4/10.0.0.1/10.0.0.2/111/222/Ethernet:IPv4:UDP'
  const rotated = '02:00:00:00:00:01/04:00:00:00:00:02/vlan-a/IPv4/10.0.0.1/10.0.0.2/333/444/Ethernet:IPv4:UDP'
  const reverse = '04:00:00:00:00:02/02:00:00:00:00:01/vlan-a/IPv4/10.0.0.2/10.0.0.1/222/111/Ethernet:IPv4:UDP'
  const wrongReversePorts = '04:00:00:00:00:02/02:00:00:00:00:01/vlan-a/IPv4/10.0.0.2/10.0.0.1/999/888/Ethernet:IPv4:UDP'
  const ids = [forward, rotated, reverse, wrongReversePorts]
  const queries = [forward, reverse]
  const index = new OrderedAlarmSeriesIndex(ids)
  const group = { id: 'synthetic-orientation-audit', series_ids: ids }
  const groupIndex = new AlarmSeriesGroupIndex([group])
  const evidence = { orientations: [], errors: [], equalityChecks: 0, equalQueries: 0 }
  resetIndexCounts()

  for (const orientation of ['indexed-left', 'query-left']) {
    for (let queryOrdinal = 0; queryOrdinal < queries.length; queryOrdinal += 1) {
      const query = queries[queryOrdinal]
      const beforeCandidate = index.candidateVerifications
      const beforeCalls = observedIndex.calls
      const indexed = index.findMatches(query, orientation)
      const candidateDelta = index.candidateVerifications - beforeCandidate
      const callDelta = observedIndex.calls - beforeCalls
      const slow = []
      for (let ordinal = 0; ordinal < ids.length; ordinal += 1) {
        const id = ids[ordinal]
        const matched = orientation === 'indexed-left'
          ? realMatcher(id, query)
          : realMatcher(query, id)
        if (matched) slow.push({ ordinal, seriesId: id })
      }
      const equal = isDeepStrictEqual(indexed, slow)
      evidence.equalityChecks += 1
      if (equal) evidence.equalQueries += 1
      else evidence.errors.push({ orientation, queryOrdinal, check: 'full-output-equality' })
      if (candidateDelta !== callDelta) evidence.errors.push({ orientation, queryOrdinal, check: 'candidate-counter' })
      evidence.orientations.push({
        orientation,
        queryOrdinal,
        candidateVerifications: candidateDelta,
        actualMatcherCalls: callDelta,
        equal,
      })

      const beforeGroupCandidate = groupIndex.candidateVerifications
      const beforeGroupCalls = observedIndex.calls
      const indexedGroupOutput = orientation === 'indexed-left'
        ? projectIndexed(groupIndex.findGroupsForSeries([query]))
        : projectIndexed(groupIndex.findMembersForGroup(group, [query], orientation))
      const groupCandidateDelta = groupIndex.candidateVerifications - beforeGroupCandidate
      const groupCallDelta = observedIndex.calls - beforeGroupCalls
      const allSlowMembers = ids.flatMap((seriesId, memberOrdinal) => {
        const matched = orientation === 'indexed-left'
          ? realMatcher(seriesId, query)
          : realMatcher(query, seriesId)
        return matched ? [{ groupOrdinal: 0, memberId: seriesId, memberOrdinal }] : []
      })
      const expectedGroupOutput = orientation === 'indexed-left' ? allSlowMembers.slice(0, 1) : allSlowMembers
      const groupEqual = isDeepStrictEqual(indexedGroupOutput, expectedGroupOutput)
      evidence.equalityChecks += 1
      if (groupEqual) evidence.equalQueries += 1
      else evidence.errors.push({ orientation, queryOrdinal, check: 'group-first-member-equality' })
      if (groupCandidateDelta !== groupCallDelta) {
        evidence.errors.push({ orientation, queryOrdinal, check: 'group-candidate-counter' })
      }
      evidence.orientations.push({
        orientation,
        queryOrdinal,
        groupCandidateVerifications: groupCandidateDelta,
        groupActualMatcherCalls: groupCallDelta,
        groupEqual,
      })
    }
  }
  return evidence
}

function runDistributed(queryStart, queryCount) {
  const section = makeSection('distributed')
  const groups = buildGroups(GROUP_COUNT, SEED)
  const queries = buildDistributedQueries(groups, SEED)
  const fixtureBefore = projectionHash(groups, queries)
  const groupOrdinalByReference = createGroupOrdinalMap(groups)
  const buildStart = performance.now()
  const index = new AlarmSeriesGroupIndex(groups)
  const indexBuildMs = milliseconds(buildStart)
  const lookupResults = new Map()
  const perQueryCandidateVerifications = []
  const perQueryMatcherCalls = []
  index.resetCandidateVerifications()
  resetIndexCounts()
  const lookupStart = performance.now()

  for (let queryIndex = queryStart; queryIndex < queryStart + queryCount; queryIndex += 1) {
    const beforeCandidate = index.candidateVerifications
    const beforeCalls = observedIndex.calls
    try {
      const result = projectIndexed(index.findGroupsForSeries([queries[queryIndex]]))
      lookupResults.set(queryIndex, result)
    } catch (_error) {
      recordError(section, 'indexed-query-error', queryIndex)
    }
    const candidateDelta = index.candidateVerifications - beforeCandidate
    const callDelta = observedIndex.calls - beforeCalls
    perQueryCandidateVerifications.push(candidateDelta)
    perQueryMatcherCalls.push(callDelta)
    if (candidateDelta !== callDelta) recordError(section, 'candidate-counter-delta', queryIndex)
    if ((queryIndex - queryStart + 1) % 100 === 0 || queryIndex + 1 === queryStart + queryCount) {
      process.stderr.write(`${JSON.stringify({ event: 'progress', section: 'distributed-index', completedQueries: queryIndex - queryStart + 1 })}\n`)
    }
  }
  const lookupMs = milliseconds(lookupStart)
  const candidateVerifications = index.candidateVerifications
  const indexMatcherCalls = observedIndex.calls
  const indexMatcherResults = { matched: observedIndex.matched, unmatched: observedIndex.unmatched }

  resetSlowCounts()
  const slowResults = new Map()
  const equalityByQuery = []
  const completedQueryIndices = []
  const slowStart = performance.now()
  for (let queryIndex = queryStart; queryIndex < queryStart + queryCount; queryIndex += 1) {
    let slowOutput
    try {
      slowOutput = buildSlowProjection(groups, queries[queryIndex], groupOrdinalByReference)
      slowResults.set(queryIndex, slowOutput)
    } catch (_error) {
      recordError(section, 'slow-reference-error', queryIndex)
    }
    const indexedOutput = lookupResults.get(queryIndex)
    if (slowOutput !== undefined && indexedOutput !== undefined) {
      const equal = isDeepStrictEqual(indexedOutput, slowOutput)
      section.equalityChecks += 1
      if (equal) section.equalQueries += 1
      else recordError(section, 'full-output-equality', queryIndex)
      equalityByQuery.push({ queryIndex, equal })
      completedQueryIndices.push(queryIndex)
    } else {
      equalityByQuery.push({ queryIndex, equal: false })
    }
    if ((queryIndex - queryStart + 1) % 100 === 0 || queryIndex + 1 === queryStart + queryCount) {
      process.stderr.write(`${JSON.stringify({ event: 'progress', section: 'distributed-oracle', completedQueries: queryIndex - queryStart + 1 })}\n`)
    }
  }
  const slowReferenceMs = milliseconds(slowStart)
  const actualSlowMatcherCalls = observedSlow.calls
  const theoreticalNaiveComparisons = queryCount * GROUP_COUNT * MEMBERS_PER_GROUP
  const independentSlowResults = { matched: observedSlow.matched, unmatched: observedSlow.unmatched }
  const candidateRatioActualSlow = actualSlowMatcherCalls === 0
    ? null
    : candidateVerifications / actualSlowMatcherCalls
  const candidateRatioTheoretical = theoreticalNaiveComparisons === 0
    ? null
    : candidateVerifications / theoreticalNaiveComparisons
  const fixtureAfter = projectionHash(groups, queries)

  if (fixtureBefore !== fixtureAfter) recordError(section, 'fixture-nonmutation')
  if (candidateVerifications !== indexMatcherCalls) recordError(section, 'candidate-counter-total')
  if (section.equalityChecks !== queryCount) recordError(section, 'incomplete-equality-checks')
  if (completedQueryIndices.length !== queryCount) recordError(section, 'incomplete-query-completion')
  if (actualSlowMatcherCalls > theoreticalNaiveComparisons) recordError(section, 'slow-call-count-exceeds-naive-comparisons')
  if (candidateRatioActualSlow === null || candidateRatioActualSlow > 0.01) recordError(section, 'candidate-ratio-over-one-percent')
  if (queryCount > 0 && (indexMatcherResults.matched === 0 || indexMatcherResults.unmatched === 0)) {
    recordError(section, 'distributed-positive-and-negative-verifications')
  }

  return {
    ...section,
    status: section.errors.length === 0 ? 'completed' : 'failed',
    start: queryStart,
    endExclusive: queryStart + queryCount,
    count: queryCount,
    completedQueryIndices,
    equalityByQuery,
    indexBuildMs,
    lookupMs,
    slowReferenceMs,
    candidateVerifications,
    actualIndexMatcherCalls: indexMatcherCalls,
    indexMatcherResults,
    perQueryCandidateVerifications,
    perQueryMatcherCalls,
    actualSlowMatcherCalls,
    slowMatcherResults: independentSlowResults,
    theoreticalNaiveComparisons,
    candidateRatioActualSlow,
    candidateRatioTheoretical,
    fixtureProjectionUnchanged: fixtureBefore === fixtureAfter,
    fullMandatoryCoverage: queryStart === 0 && queryCount === TOTAL_QUERIES &&
      completedQueryIndices.length === TOTAL_QUERIES && section.equalQueries === TOTAL_QUERIES,
  }
}

function buildScalingQueries(groups) {
  return SCALING_GROUP_ORDINALS.map((groupOrdinal, queryOrdinal) => {
    const group = groups[groupOrdinal]
    assert.ok(group, 'scaling query group exists')
    const memberOrdinal = 1 + (queryOrdinal % 7)
    const query = group.series_ids[memberOrdinal]
    assert.ok(query, 'scaling query member exists')
    return query
  })
}

function runScaling() {
  const section = makeSection('scaling')
  const runs = []
  let baselineCandidateCalls
  let baselineKeyFingerprints
  for (const groupCount of SCALING_GROUP_COUNTS) {
    const groups = buildGroups(groupCount, SEED)
    const queries = buildScalingQueries(groups)
    const keyFingerprints = queries.map((query) => fingerprint(uci.portCollapseBaseKey(query)))
    const fixtureBefore = projectionHash(groups, queries)
    const groupOrdinalByReference = createGroupOrdinalMap(groups)
    const buildStart = performance.now()
    const index = new AlarmSeriesGroupIndex(groups)
    const indexBuildMs = milliseconds(buildStart)
    index.resetCandidateVerifications()
    resetIndexCounts()
    const lookupResults = []
    const perQueryCandidateVerifications = []
    const perQueryMatcherCalls = []
    const lookupStart = performance.now()
    for (let queryOrdinal = 0; queryOrdinal < queries.length; queryOrdinal += 1) {
      const beforeCandidate = index.candidateVerifications
      const beforeCalls = observedIndex.calls
      const indexed = projectIndexed(index.findGroupsForSeries([queries[queryOrdinal]]))
      const candidateDelta = index.candidateVerifications - beforeCandidate
      const callDelta = observedIndex.calls - beforeCalls
      lookupResults.push(indexed)
      perQueryCandidateVerifications.push(candidateDelta)
      perQueryMatcherCalls.push(callDelta)
      if (candidateDelta !== callDelta) recordError(section, 'candidate-counter-delta', queryOrdinal)
    }
    const lookupMs = milliseconds(lookupStart)
    const candidateVerifications = index.candidateVerifications
    const actualIndexMatcherCalls = observedIndex.calls
    resetSlowCounts()
    const equalityByQuery = []
    const slowStart = performance.now()
    for (let queryOrdinal = 0; queryOrdinal < queries.length; queryOrdinal += 1) {
      const slow = buildSlowProjection(groups, queries[queryOrdinal], groupOrdinalByReference)
      const equal = isDeepStrictEqual(lookupResults[queryOrdinal], slow)
      section.equalityChecks += 1
      if (equal) section.equalQueries += 1
      else recordError(section, 'full-output-equality', queryOrdinal)
      equalityByQuery.push({ queryIndex: queryOrdinal, equal })
    }
    const slowReferenceMs = milliseconds(slowStart)
    const actualSlowMatcherCalls = observedSlow.calls
    const theoreticalNaiveComparisons = groupCount * MEMBERS_PER_GROUP * queries.length
    const fixtureAfter = projectionHash(groups, queries)
    if (fixtureBefore !== fixtureAfter) recordError(section, 'fixture-nonmutation')
    if (candidateVerifications !== actualIndexMatcherCalls) recordError(section, 'candidate-counter-total')
    if (baselineCandidateCalls === undefined) baselineCandidateCalls = candidateVerifications
    else if (candidateVerifications !== baselineCandidateCalls) recordError(section, 'candidate-calls-scale-with-unrelated-groups')
    if (baselineKeyFingerprints === undefined) baselineKeyFingerprints = keyFingerprints
    else if (!isDeepStrictEqual(keyFingerprints, baselineKeyFingerprints)) recordError(section, 'scaling-query-tuple-keys-changed')

    runs.push({
      groupCount,
      memberCount: groupCount * MEMBERS_PER_GROUP,
      selectedQueryCount: queries.length,
      selectedGroupOrdinals: SCALING_GROUP_ORDINALS,
      queryTupleKeyFingerprints: keyFingerprints,
      completedQueryIndices: queries.map((_query, queryOrdinal) => queryOrdinal),
      equalityByQuery,
      equalityChecks: queries.length,
      equalQueries: equalityByQuery.filter(({ equal }) => equal).length,
      errors: [],
      indexBuildMs,
      lookupMs,
      slowReferenceMs,
      candidateVerifications,
      actualIndexMatcherCalls,
      perQueryCandidateVerifications,
      perQueryMatcherCalls,
      actualSlowMatcherCalls,
      slowMatcherResults: { matched: observedSlow.matched, unmatched: observedSlow.unmatched },
      theoreticalNaiveComparisons,
      fixtureProjectionUnchanged: fixtureBefore === fixtureAfter,
    })
  }
  if (section.equalityChecks !== SCALING_GROUP_COUNTS.length * SCALING_GROUP_ORDINALS.length) {
    recordError(section, 'incomplete-scaling-equality-checks')
  }
  if (runs.some((run) => run.equalityChecks !== run.equalQueries)) recordError(section, 'scaling-output-mismatch')
  if (runs.some((run) => run.errors.length > 0)) recordError(section, 'scaling-run-errors')
  return {
    ...section,
    status: section.errors.length === 0 ? 'completed' : 'failed',
    queryGroupOrdinals: SCALING_GROUP_ORDINALS,
    queryTupleKeyFingerprints: baselineKeyFingerprints,
    candidateVerificationsUnchangedAcrossSizes: runs.length === SCALING_GROUP_COUNTS.length &&
      runs.every((run) => run.candidateVerifications === baselineCandidateCalls),
    runs,
  }
}

function buildSameKeyGroup(memberCount) {
  const sourceMac = '02:00:00:00:00:01'
  const destinationMac = '04:00:00:00:00:02'
  const members = Array.from({ length: memberCount }, (_, memberOrdinal) => [
    sourceMac,
    destinationMac,
    'vlan-adversarial',
    'IPv4',
    '10.250.0.1',
    '10.250.0.2',
    String(10000 + memberOrdinal),
    String(30000 + memberOrdinal),
    'Ethernet:IPv4:UDP',
  ].join('/'))
  return { id: `synthetic-same-key-${memberCount}`, series_ids: members }
}

function runWorstCase() {
  const section = makeSection('worst-case')
  const runs = []
  for (const memberCount of [1000, 2000]) {
    const group = buildSameKeyGroup(memberCount)
    const groups = [group]
    const query = [
      '02:00:00:00:00:01',
      '04:00:00:00:00:02',
      'vlan-adversarial',
      'IPv4',
      '10.250.0.1',
      '10.250.0.2',
      '65000',
      '65001',
      'Ethernet:IPv4:UDP',
    ].join('/')
    const fixtureBefore = projectionHash(groups, [query])
    const groupOrdinalByReference = createGroupOrdinalMap(groups)
    const buildStart = performance.now()
    const index = new AlarmSeriesGroupIndex(groups)
    const indexBuildMs = milliseconds(buildStart)
    index.resetCandidateVerifications()
    resetIndexCounts()
    const lookupStart = performance.now()
    const indexed = projectIndexed(index.findGroupsForSeries([query]))
    const lookupMs = milliseconds(lookupStart)
    const candidateVerifications = index.candidateVerifications
    const actualIndexMatcherCalls = observedIndex.calls
    resetSlowCounts()
    const slowStart = performance.now()
    const slow = buildSlowProjection(groups, query, groupOrdinalByReference)
    const slowReferenceMs = milliseconds(slowStart)
    const actualSlowMatcherCalls = observedSlow.calls
    const equal = isDeepStrictEqual(indexed, slow)
    const fixtureAfter = projectionHash(groups, [query])
    const errors = []
    if (!equal) errors.push({ check: 'full-output-equality' })
    if (candidateVerifications !== actualIndexMatcherCalls) errors.push({ check: 'candidate-counter-total' })
    if (candidateVerifications !== memberCount) errors.push({ check: 'same-key-candidate-linearity' })
    if (fixtureBefore !== fixtureAfter) errors.push({ check: 'fixture-nonmutation' })
    section.equalityChecks += 1
    if (equal) section.equalQueries += 1
    for (const error of errors) section.errors.push({ memberCount, ...error })
    runs.push({
      groupCount: 1,
      memberCount,
      completedQueryIndices: [0],
      equalityByQuery: [{ queryIndex: 0, equal }],
      equalityChecks: 1,
      equalQueries: equal ? 1 : 0,
      errors,
      indexBuildMs,
      lookupMs,
      slowReferenceMs,
      candidateVerifications,
      actualIndexMatcherCalls,
      indexMatcherResults: { matched: observedIndex.matched, unmatched: observedIndex.unmatched },
      actualSlowMatcherCalls,
      slowMatcherResults: { matched: observedSlow.matched, unmatched: observedSlow.unmatched },
      theoreticalNaiveComparisons: memberCount,
      fixtureProjectionUnchanged: fixtureBefore === fixtureAfter,
    })
  }
  if (runs[1]?.candidateVerifications !== (runs[0]?.candidateVerifications ?? 0) * 2) {
    recordError(section, 'same-key-verifications-not-linear')
  }
  if (runs.some((run) => run.errors.length > 0)) recordError(section, 'same-key-run-errors')
  return {
    ...section,
    status: section.errors.length === 0 ? 'completed' : 'failed',
    countsGrowLinearly: runs.length === 2 &&
      runs[1].candidateVerifications === runs[0].candidateVerifications * 2,
    runs,
  }
}

function sourceFilesUnchanged() {
  return SOURCE_PATHS.every((relativePath) =>
    sourceBefore.get(relativePath).equals(fs.readFileSync(path.join(ROOT, relativePath))),
  )
}

function main() {
  const result = {
    benchmark: 'C.5 alarm series index opt-in benchmark',
    status: 'failed',
    seed: `0x${SEED.toString(16)}`,
    groups: GROUP_COUNT,
    membersPerGroup: MEMBERS_PER_GROUP,
    totalMembers: GROUP_COUNT * MEMBERS_PER_GROUP,
    totalQueries: TOTAL_QUERIES,
    invocation: null,
    orientationAudit: null,
    distributedBatch: null,
    scaling: null,
    worstCase: null,
    sourceFilesUnchanged: null,
    errors: [],
  }

  try {
    const options = parseArguments(process.argv.slice(2))
    result.invocation = {
      section: options.section,
      queryStart: options.queryStart,
      queryEndExclusive: options.queryStart + options.queryCount,
      queryCount: options.queryCount,
    }
    result.orientationAudit = runOrientationAudit()
    if (result.orientationAudit.errors.length > 0) result.errors.push({ check: 'orientation-audit' })

    const selected = options.section === 'all'
      ? new Set(['distributed', 'scaling', 'worst-case'])
      : new Set([options.section])
    if (selected.has('distributed')) {
      result.distributedBatch = runDistributed(options.queryStart, options.queryCount)
      if (result.distributedBatch.errors.length > 0) result.errors.push({ check: 'distributed' })
    } else {
      result.distributedBatch = {
        status: 'not-run-by-section-selection',
        start: options.queryStart,
        endExclusive: options.queryStart + options.queryCount,
        count: options.queryCount,
        completedQueryIndices: [],
        equalityByQuery: [],
        equalityChecks: 0,
        equalQueries: 0,
        errors: [],
        counters: null,
      }
    }
    if (selected.has('scaling')) {
      result.scaling = runScaling()
      if (result.scaling.errors.length > 0) result.errors.push({ check: 'scaling' })
    }
    if (selected.has('worst-case')) {
      result.worstCase = runWorstCase()
      if (result.worstCase.errors.length > 0) result.errors.push({ check: 'worst-case' })
    }
    result.sourceFilesUnchanged = sourceFilesUnchanged()
    if (!result.sourceFilesUnchanged) result.errors.push({ check: 'source-files-nonmutation' })
    if (result.orientationAudit.equalityChecks !== result.orientationAudit.equalQueries) {
      result.errors.push({ check: 'orientation-audit-equality' })
    }
    result.status = result.errors.length === 0 ? 'completed' : 'failed'
  } catch (error) {
    result.errors.push({
      check: 'benchmark-execution',
      message: error instanceof Error ? error.message : 'Unknown benchmark error',
    })
    try {
      result.sourceFilesUnchanged = sourceFilesUnchanged()
    } catch (_sourceError) {
      result.sourceFilesUnchanged = false
    }
  }

  process.stdout.write(`${JSON.stringify(result)}\n`)
  if (result.status !== 'completed') process.exitCode = 1
}

main()
