export default function AlertCard({alert,selected,onSelect}){
  const level=alert.severity||'info';
  return <button type="button" className={'event-row'+(selected?' selected':'')} onClick={onSelect} aria-pressed={selected}>
    <span className={'severity '+level}>{level}</span>
    <span className="event-info"><strong>{alert.title||alert.type}</strong><span className="mono">{alert.source}</span><span className="event-summary">{alert.logData}</span></span>
    <span className="event-right"><span>{alert.status||'New'}</span><time>{new Date(alert.createdAt).toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit',hour12:false})}</time></span>
  </button>;
}
