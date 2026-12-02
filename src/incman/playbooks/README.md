# Bundled playbooks (incman v0.3)

Written for this project in our own words from general incident-response
practice. They follow the life-cycle and the kinds of activity described in
public guidance, but no sentence is copied from it:

- NIST SP 800-61 Rev. 3 (April 2025), *Incident Response Recommendations and
  Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*
  — https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CISA, *Federal Government Cybersecurity Incident and Vulnerability Response
  Playbooks* (November 2021) — https://www.cisa.gov/news-events/news/incident-and-vulnerability-response-playbooks
- CISA et al., *#StopRansomware Guide* (2023) — https://www.cisa.gov/stopransomware/ransomware-guide

They are starting points. Copy one into your workspace's `playbooks/`
directory and adapt step names, weights and guidance to your environment
(`incman init` does the copy). Weights: 9 critical (gated), 3 important,
1 normal. A step with `when` applies only after the named fact is set to the
given value (`incman fact CASE NAME VALUE`, or the Facts box in the web UI).

They have not been reviewed by a practising incident-response team; treat
them as drafts to adapt.
