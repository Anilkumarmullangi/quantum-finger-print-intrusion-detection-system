import React from 'react'

export default function CaptureObservation({channel}) {
  if (channel.mode !== 'pcap') return null
  const health = {
    RECEIVING: 'Receiving packets',
    AWAITING_PACKETS: 'Awaiting packets',
    CAPTURE_ERROR: 'Capture unavailable',
  }[channel.capture_status]
  return <small>{health} · {channel.scored_at
    ? 'Last scored ' + new Date(channel.scored_at * 1000).toLocaleTimeString()
    : 'No scored window yet'}</small>
}
