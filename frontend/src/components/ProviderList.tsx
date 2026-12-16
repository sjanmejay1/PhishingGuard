import type { ProvidersResponse, ProviderStatus } from "@/lib/types";

const STATUS_TEXT: Record<ProviderStatus["status"], string> = {
  ok: "Active",
  disabled: "Off",
  error: "Problem",
  stale: "Out of date",
  not_loaded: "Loading",
};

export default function ProviderList({ providers }: { providers: ProvidersResponse }) {
  return (
    <>
      <ul className="providers">
        {providers.providers.map((provider) => (
          <li key={provider.name} className={`provider provider--${provider.status}`}>
            <span className="provider__name">{provider.name}</span>
            <span className="provider__state">{STATUS_TEXT[provider.status]}</span>
            {provider.detail && <span className="provider__detail">{provider.detail}</span>}
          </li>
        ))}
      </ul>
      <p className="muted small">
        {providers.dns_checks ? "DNS checks are on." : "DNS checks are off."}{" "}
        {providers.online_lookups
          ? "Online lookups are on for sources with an API key."
          : "Online lookups are off; only local feeds are used."}
      </p>
    </>
  );
}
