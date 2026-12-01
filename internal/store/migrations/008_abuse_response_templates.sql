-- The abuse team's 45 email response templates, copied from AbuseDesk
-- (migration 079, 30 November 2026). {{case.target}} and {{today}} fill in
-- from the case; every [bracketed prompt] must be replaced or deleted before a
-- letter can be exported as a PDF or recorded as sent. A template whose name
-- already exists is left untouched; administrators can edit or hide these like
-- any other template.
WITH seed(name, subject, body) AS (VALUES
($t$Complainant · Anonymize.com proxy service$t$,$t$Request for WHOIS Information$t$,$t$Hello,

Thank you for contacting Anonymize.com.

Anonymize.com is a proxy service for the WHOIS record of domain names. We do not control the registration of domains or the hosting services attached to a domain.

We encourage you to contact the abuse team of the Registrar and hosting provider of your complaint and provide them evidence so they can review.

abuse@epik.com$t$),
($t$Complainant · No evidence provided (Epik)$t$,$t$Request for Additional Evidence$t$,$t$Hello,

This is confirmation that we received your complaint.

[Keep one Option line below, remove its marker and delete the other.]
[Option] Unfortunately, you provided no documentary or electronic evidence.
[Option] Unfortunately, the evidence you provided is a link, and for security reasons we do not click links within abuse complaints.
[Attorney-delivered complaints only, otherwise delete this line] Nor did you provide the name of the client you are representing.

Please provide evidence of the abuse [and the name of your client, or delete] via screenshots showing the full URL in the native URL bar and the offending content, so we can review.

You may also wish to review Epik’s Abuse Policy (https://www.epik.com/abuse-policy/) or the ICANN Registrar Stakeholder Group Guide to Registrar Abuse Reporting Practices (https://rrsg.org/wp-content/uploads/2020/03/Guide-to-Registrar-Abuse-Reporting-v1.8.pdf).$t$),
($t$Complainant · No evidence provided (Domain Registry)$t$,$t$Request for Additional Evidence$t$,$t$Hello,

This is confirmation that we received your complaint.

[Keep one Option line below, remove its marker and delete the other.]
[Option] Unfortunately, you provided no documentary or electronic evidence.
[Option] Unfortunately, the evidence you provided is a link, and for security reasons we do not click links within abuse complaints.
[Attorney-delivered complaints only, otherwise delete this line] Nor did you provide the name of the client you are representing.

Please provide evidence of the abuse [and the name of your client, or delete] via screenshots showing the full URL in the native URL bar and the offending content, so we can review.

You may also wish to review Domain Registry’s Abuse Policy (https://www.domainregistry.com/abuse-policy/) or the ICANN Registrar Stakeholder Group Guide to Registrar Abuse Reporting Practices (https://rrsg.org/wp-content/uploads/2020/03/Guide-to-Registrar-Abuse-Reporting-v1.8.pdf).$t$),
($t$Registrant · General complaint notice$t$,$t$Abuse complaint against {{case.target}}$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

We are your Registrar, not your host; however, we are passing along this complaint to ensure you’re aware of it. If you have any questions, please let us know.

Complaint:
[Paste the complaint here.]
[Attach the evidence in your mail program, or paste it here. Delete this line.]$t$),
($t$Registrant · Monitoring service report (Netcraft etc.)$t$,$t$Notice of Abuse Complaint Regarding {{case.target}}$t$,$t$Hello,

We are writing to notify you that we have received an abuse complaint from [name of monitoring service, e.g. Netcraft] regarding your domain, {{case.target}}. The report alleges that the domain may be involved in [abuse type], based on the following information: [brief summary of evidence, such as URLs or timestamps].

Please investigate this matter promptly and take any necessary steps to resolve the issue, including securing your systems and removing any offending content.

We request that you confirm the actions taken by [deadline]. If the issue is not addressed within this timeframe, the domain may be subject to enforcement actions, including suspension, in accordance with our Terms of Service.

If you believe this report has been made in error, please reply with any relevant information or supporting evidence.$t$),
($t$Registrant · Phishing 1 (opportunity to fix)$t$,$t$URGENT - Abuse complaint against {{case.target}} - Response Required$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

[Complainant] informed Epik that this domain is engaged in a phishing attack against [targeted company] and its customers, see attached. This activity is a violation of our Terms of Service.
[Attach the evidence in your mail program, or paste it here. Delete this line.]

At this time, the domain has been locked and we are giving you 72hrs to remove the content and REPLY HERE letting us know. Failure to do so will result in the domain being suspended for violating one or more of your agreements with Epik, including the Acceptable Use Policy section C.

Epik has a zero-tolerance policy regarding phishing; therefore, if another domain you own engages in this activity, your account will be banned.$t$),
($t$Registrant · Phishing 2 (repeat offender, domain removed)$t$,$t$URGENT - Abuse Complaint Against {{case.target}}$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

[Complainant] has informed Epik that this domain is engaged in a phishing attack against [targeted company] and its customers, see attached. This activity is a violation of our Terms of Service.
[Attach the evidence in your mail program, or paste it here. Delete this line.]

At this time, the domain has been removed from your account for violating one or more of your agreements with Epik, including the Acceptable Use Policy section C [section number].

Epik has a zero-tolerance policy regarding phishing; therefore, if another domain you own engages in this activity, your account will be banned.$t$),
($t$Registrant · Phishing 3 (bank phishing)$t$,$t$URGENT - Abuse complaint against {{case.target}}$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

[Complainant] informed Epik that this domain is engaged in a bank phishing attack against [targeted bank] and its customers, see attached. This activity is a violation of our Terms of Service.
[Attach the evidence in your mail program, or paste it here. Delete this line.]

Epik has a zero-tolerance policy regarding bank phishing; therefore, the domain has been suspended for violating one or more of your agreements with Epik, including the Acceptable Use Policy section C and your account has been banned.$t$),
($t$Registrant · Malicious redirect$t$,$t$URGENT - Abuse complaint against {{case.target}}$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

Epik was informed that this domain has an abusive redirect that is engaged in phishing against [targeted company] and its customers. This activity is a violation of our Terms of Service.

We are giving you 72hrs to remove the redirect and REPLY HERE letting us know that the malicious redirect is down. Failure to do so will result in the domain being suspended for violating one or more of your agreements with Epik.

Epik has a zero-tolerance policy regarding phishing; therefore, if another domain you own engages in this activity, your account may be banned.$t$),
($t$Registrant · Flagged registration (domain suspended)$t$,$t$Flagged domain registration - {{case.target}}$t$,$t$Hello,

We are reaching out regarding a domain that was recently registered in your account, {{case.target}}.

This domain has been flagged for potential phishing activities due to the fact that it contains the name "[flagged name]".

At this time, your shopping cart has been blocked and the domain has been suspended due to the phishing potential of this domain until this is resolved per Epik’s Domain Name Registration Agreement and Universal Terms of Service.

Please respond to this email by [deadline, e.g. 0500 PST Monday, April 28, 2025], explaining your intentions with this domain or your account will be banned.$t$),
($t$Registrant · Flagged registration (domain locked)$t$,$t$Flagged domain registration - {{case.target}}$t$,$t$Hello,

We are reaching out regarding a domain that was recently registered in your account, {{case.target}}.

This domain has been flagged for potential phishing activities since it contains the word "[flagged word]".

At this time, your shopping cart has been blocked and the domain locked until this is resolved per Epik’s Domain Name Registration Agreement.

Please respond to this email by tomorrow, [date], explaining your intentions with this domain or your account will be banned.$t$),
($t$Registrant · Child abuse material complaint (suspension and ban)$t$,$t$Notice of Domain Suspension and Prohibited Content Violation$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]

Hello,

We are writing to inform you about the suspension of your domain name, {{case.target}}, registered with Epik. The purpose of this communication is to address the violation of our Terms of Service, specifically regarding the presence of prohibited content on your website.

Upon careful review, we have determined that your website's content violates our published terms of service, which strictly prohibit the hosting or promotion of content that falls within the category of prohibited content. This policy is in place to ensure compliance with legal and ethical standards as well as ICANN rules. Compliance with our Terms of Service is essential to maintaining a secure online environment for all our customers.

Epik.com received a complaint from [complainant name] regarding the distribution of child pornography on this domain. Due to the nature of this complaint, the domain has been removed from your account and your account permanently banned for violating one or more of your agreements with Epik, including the Acceptable Use Policy section C.$t$),
($t$Registrant · Trademark complaint notice$t$,$t$Trademark complaint against {{case.target}}$t$,$t$Hello,

We are reaching out regarding a trademark infringement complaint Epik received against your domain {{case.target}}.

Epik has informed the complainant that dispute resolution procedures are available for all ICANN generic top-level domains, including {{case.target}}, including the Uniform Domain-Name Dispute Resolution Policy (https://www.icann.org/resources/pages/help/dndr/udrp-en) and its complement, the Uniform Rapid Suspension System (https://www.icann.org/urs-en), which is available in certain cases.

We have not received a court order; however, we ask that you please review the complaint below [and attached documents, or delete if none], and REPLY HERE letting us know if you plan to defend the domain or have it removed from your account.

Complaint:
[Paste the complaint here.]
[Attach any documents in your mail program. Delete this line.]$t$),
($t$Registrant · Trademark infringement verified (extenuating circumstances)$t$,$t$Notice of Trademark Infringement Complaint Against Your Domain {{case.target}}$t$,$t$Hello,

We are contacting you regarding a verified trademark infringement complaint that Epik has received concerning your domain {{case.target}}.

The complainant has provided evidence that your domain is infringing on their trademark rights. This violation is against our Terms of Service and constitutes a serious breach of our agreements.

As a result, we have temporarily locked the domain and are requesting that you take immediate action to address this issue within the next 72 hours. Please respond to this email once the infringing content has been removed.

Failure to comply with this request may lead to the suspension of your domain for violating our policies and agreements with Epik, including the Acceptable Use Policy section C.

Please be aware that Epik has a strict policy against trademark infringement, and repeated violations may result in the suspension of your account.

Thank you for your prompt attention to this matter.

[Attach evidence of trademark infringement in your mail program, if available. Delete this line.]$t$),
($t$Complainant · Trademark 1 (no letter of authorization)$t$,$t$Request for Letter of Authorization$t$,$t$Hello,

This is confirmation that we received your complaint.

Unfortunately, you did not provide your LOA or the name of the client that you're representing.

Please provide us with the above so we can review your complaint.$t$),
($t$Complainant · Trademark 2 (registrant notified, UDRP and URS)$t$,$t$Confirmation of Receipt of Complaint$t$,$t$Hello,

This is confirmation that we received your complaint.

We have notified the Registrant of your complaint.

If you believe the domain name itself infringes a trademark, you should first review this informational page on ICANN’s site: https://www.icann.org/resources/pages/trademark-infringement-2017-06-20-en. ICANN’s Uniform Domain Name Dispute Resolution ("UDRP", https://www.icann.org/resources/pages/help/dndr/udrp-en) is the best resolution for trademark infringement scenarios.

In cases of clear-cut infringement, ICANN offers an expedited framework for intellectual property rights holders called Uniform Rapid Suspension ("URS", https://www.icann.org/resources/pages/urs-2014-01-09-en).$t$),
($t$Complainant · Illegal pharma (forwarded to registrant)$t$,$t$Re: [original subject line]$t$,$t$Hello,

Thank you for submitting your abuse report.

We've determined that the content you reported is not hosted by Epik. While Epik may be the listed registrar, the user is actually the one controlling the content in question. However, we have forwarded your complaint to said user.

We'll investigate your complaint further to determine what additional actions, if any, need to be taken in this case. If you wish to provide additional information to us or our customer regarding this case, please reply to this email.

Thanks again for alerting us to this issue.$t$),
($t$Complainant · General content removal request (not hosted)$t$,$t$Re: [original subject line]$t$,$t$Hello,

Thank you for submitting your abuse report.

We've determined that the content you reported is not hosted by Epik. While Epik may be the listed registrar, the user is actually the one controlling the content in question. However, we have forwarded your complaint to said user.

We'll investigate your complaint further to determine what additional actions, if any, need to be taken in this case. If you wish to provide additional information to us or our customer regarding this case, please reply to this email.

Thanks again for alerting us to this issue.$t$),
($t$Registrant · Illegal pharma notice$t$,$t$Abuse Complaint Against {{case.target}} - Response Required$t$,$t$Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

We are your Registrar, not your host; however, after reviewing the domain, it appears that you're shipping the pharmaceutical drugs to individuals in the United States, and there isn't a requirement for a prescription on any of the listed items. Please see the attached screenshots on this email. This is illegal and a violation of Epik.com's Terms of Service, Acceptable Use Policy section C. Due to this, the domain has been locked until this is resolved.
[Attach the screenshots in your mail program. Delete this line.]

To avoid a domain suspension, we are asking you to explain what is going on here and confirm that you are not engaged in selling pharmaceutical drugs illegally by [deadline]. Failure to respond to this email will result in your domain being suspended.

Complaint:
[Paste the complaint here.]$t$),
($t$Complainant · LegitScript update on a pharma domain$t$,$t$Re: [original subject line]$t$,$t$Hello,

Thank you for reaching back out.

Domain: {{case.target}}
Date of last action: [date of last action]
Last action: [last action, e.g. The Registrant took steps acceptable to ICANN.]
Notes: [notes, e.g. We're monitoring closely since your team sent a separate email last week regarding this domain.]$t$),
($t$Complainant · Doxxing complaint reply$t$,$t$Re: [original subject line]$t$,$t$Hello,

Thank you for taking the time to submit your abuse report.

We will investigate the source of the activity and or content you reported to determine the originating Epik resource(s) and customer responsible (if applicable).

We may reach out to you during our investigation if we require additional information.

If you wish to provide us with additional information regarding the case, please feel free to reply directly to this email.

Thank you again for alerting us to this issue.$t$),
($t$Registrant · Domain suspension (prohibited content)$t$,$t$Notice of Domain Suspension and Prohibited Content Violation$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]
[Edit this email to match the situation. Delete this line.]

Dear [registrant name],

We are writing to inform you about the suspension of your domain name, {{case.target}}, registered with Epik. The purpose of this communication is to address the violation of our Terms of Service, specifically regarding the presence of prohibited content on your website.

Upon careful review, we have determined that your website's content violates our published terms of service, which strictly prohibit the hosting or promotion of content that falls within the category of prohibited content. This policy is in place to ensure compliance with legal and ethical standards as well as ICANN rules.

In order to reinstate your domain name, we request that you promptly remove all prohibited content from your website. Once the necessary changes have been made, please notify us so that we may perform a further review to ensure compliance.

The specific identified content includes:
[List each URL of the prohibited content, one per line.]

Should you choose not to remove the prohibited content or fail to address this issue within 72 hours, we may take further action which may include but is not limited to the cancellation of your domain name without any further notice. We emphasize that it is your responsibility as the domain owner to ensure that the content hosted on your website adheres to our policies at all times. Please note that the above URL(s) may not be all the prohibited content on your site, and we encourage you to ensure that there is no additional prohibited content that may result in the further suspension of your domain name(s).

Additionally, we want to inform you that as a customer of Epik, you have the option to transfer your domain name to another registrar if you so desire. If you decide to pursue this course of action, please let us know, and we will provide you with the necessary information and assistance to facilitate the transfer process.

Compliance with our Terms of Service is essential to maintaining a secure online environment for all our customers. We sincerely hope that you will take the appropriate steps to resolve this matter promptly.

Should you have any questions or require further clarification regarding this issue, please contact our abuse team at abuse@epik.com.

Thank you for your attention to this matter, we look forward to your prompt action in resolving the violation.$t$),
($t$Registrant · Canada cannabis violation$t$,$t$URGENT - Abuse complaint against {{case.target}}$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]

Hello,

We are reaching out regarding an abuse complaint Epik received from the Province of British Columbia – Ministry of Public Safety and Solicitor General – Community Safety Unit against your domain {{case.target}}.

It has been brought to our attention that this domain’s website is illegally selling and/or promoting cannabis through our platform and violating Canada’s Cannabis Control and Licensing Act (CCLA, https://laws-lois.justice.gc.ca/eng/acts/C-24.5/page-1.html) specifically sections 17 (1), 18 (1), and 44 (51).

At this time, the domain has been locked until we get this resolved. If you believe the above law enforcement complaint is erroneous for any reason, please provide information that substantiates your position and explains the error, such as licensing information, exemptions, etc.$t$),
($t$Complainant · Canada cannabis (usually official Canada reps)$t$,$t$Re: [original subject line]$t$,$t$Hello,

At this time we have locked the domain and reached out to the Registrant in hopes of receiving their license that we can pass to you.

Please note that we are only the Registrar, not the hosting provider. If you’re wanting the site removed, please contact the host.$t$),
($t$Registrant · Financial services complaint (UK FSMA)$t$,$t$URGENT - Abuse complaint against {{case.target}}$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]

Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

Epik has been informed by [name of financial services or regulatory authority] that your domain is unlawfully providing financial services and violating [citation of the statute or regulation]. If true, this is a violation of our Terms of Service; the notification and/or complaint is attached to this email for you to review.
[Attach the notification or complaint in your mail program. Delete this line.]

Due to the nature of this matter, a lock has been applied to the domain until we can get this resolved. We are giving you 24 hours to remove the content OR reply with documentation that substantiates your exemption or authority to provide the financial services in issue or otherwise legitimizes the subject content on the domain. Failure to respond at all to this email will result in us removing the name servers and the lock remaining fixed.$t$),
($t$Registrant · Financial services (UK FSMA) after no reply$t$,$t$Re: [original subject line]$t$,$t$In view of Epik’s receipt of [name of the financial services or regulatory authority's order] and having received no reply from you to the below notice, Epik concludes this domain is in violation of our Terms of Service. The name servers have been removed and hosting service has been canceled (if Epik provides such service). The domain will remain locked.$t$),
($t$Complainant · Registrant data request citing GDPR Article 6(1)(f)$t$,$t$Re: [original subject line]$t$,$t$Hello,

The section that you are referring to in the EU’s GDPR (Article 6(1)(f)) is not being used correctly in this situation.

"Article 6
Lawfulness of processing
1. Processing shall be lawful only if and to the extent that at least one of the following applies: (f) processing is necessary for the purposes of the legitimate interests pursued by the controller or by a third party, except where such interests are overridden by the interests or fundamental rights and freedoms of the data subject which require protection of personal data, in particular where the data subject is a child. Point (f) of the first subparagraph shall not apply to processing carried out by public authorities in the performance of their tasks."

The "controller" is the panel at ICANN for UDRPs, Uniform Domain-Name Dispute-Resolution Policy. At this time, without a court order or UDRP, we can only provide the public WHOIS information. You are welcome to file a UDRP and when a decision has been made, we will be notified and will comply.$t$),
($t$UDRP · WIPO verification response$t$,$t$Re: [original subject line]$t$,$t$[Internal: ccTLDs are not covered by the UDRP unless the registry adopted it (.co has). Delete this line.]

The following are the answers to the questions specified in your email.

(1) We confirm that we have received the Complaint sent by the Complainant and informed our client of the situation on [date informed].

(2) The domain name {{case.target}} is registered through us.

[Internal: take this from the domain's WHOIS record in Admin if privacy is not enabled; if privacy is enabled, give the account holder's information. Delete this line.]
(3) The registrant of the domain is [registrant name].

(4) Registrant Street: [street]
Registrant City: [city]
Registrant State/Province: [state or province]
Registrant Postal Code: [postal code]
Registrant Country: [country]
Registrant Phone: [phone]
Registrant Email: [email]

All 4 WHOIS contacts are the same as above.

(5) Confirmed.

(6) The expiration date for this domain is [expiration date].

(7) The lock has been applied to this domain until the contrary ruling.

(8) English.

(9) [Keep one Option line below, remove its marker and delete the other.]
[Option] This domain is not available for registration and is in good standing.
[Option] This domain is in Epik’s abuse vault as it was suspended for violating Epik.com’s Terms of Service and Registration Agreement. It is available to purchase for the renewal fee.$t$),
($t$UDRP · ADR Forum verification response$t$,$t$Re: [original subject line]$t$,$t$[Internal: ccTLDs are not covered by the UDRP unless the registry adopted it (.co has). Delete this line.]

Below are the answers to your questions:

(1) We confirm that {{case.target}} is registered at Epik and the UDRP Policy applies.

[Internal: take this from the domain's WHOIS record in Admin if privacy is not enabled; if privacy is enabled, give the account holder's information. Delete this line.]
(2) The registrant of the domain is [registrant name].

Registrant Street: [street]
Registrant City: [city]
Registrant State/Province: [state or province]
Registrant Postal Code: [postal code]
Registrant Country: [country]
Registrant Phone: [phone]
Registrant Email: [email]

(3) The lock has been applied to this domain until the contrary ruling.

(4) English.

(5) The domain is not expired nor will we allow it to.

(6) The expiration date for this domain is [expiration date].$t$),
($t$UDRP · Notify registrant once data request received$t$,$t$UDRP filed against {{case.target}}$t$,$t$Hello,

We are reaching out to inform you that a UDRP complaint has been filed against your domain {{case.target}}.

At this time, the domain has been locked until this is resolved. As we receive updates, we will notify you here but please be aware that the administrative panel appointed by the ICANN-approved dispute resolution service provider will be notifying you via the email address listed on the WHOIS record for this domain.$t$),
($t$UDRP · Annexes to registrant$t$,$t$UDRP annexes for {{case.target}}$t$,$t$[Internal: download the annexes and attach them in your mail program. Do not forward the panel's email, as it contains multiple email addresses. Delete this line.]

Hello,

We are reaching out to you with the annexes on the official UDRP complaint, please see attached.$t$),
($t$UDRP · Confirm annexes sent to account holder and registrant$t$,$t$Re: [original subject line]$t$,$t$Hello,

This is confirmation that we have received the copies of the annexes.

We have notified the Account Holder and the Registrant today, {{today}}.$t$),
($t$UDRP · Final decision for complainant (response to panel)$t$,$t$Re: [original subject line]$t$,$t$[Internal: we do not give out the auth code. The complainant must create their own Epik account; we push the domain to it and they can then get the auth code and transfer out. Delete this line.]

Hello,

Thank you for notifying us of the final decision. We will also notify the Registrant of this.

We are happy to push {{case.target}} to an account here at Epik under the Complainant on [transfer date] as long as the Registrant hasn't provided additional documentation.

If the Registrant does not, please provide the email on file for the Epik account under the Complainant's name and we will push the domain to them.$t$),
($t$UDRP · Decision email to registrant$t$,$t$Final decision for UDRP [UDRP name and case number]$t$,$t$Hello,

The panel has made its decision in [UDRP name and case number] and the domain is to be awarded to the Complainant. The document with the decision is attached to this email for your records.
[Attach the decision document in your mail program. Delete this line.]

Please be aware that you have 10 business days to file an appeal. If you don't the domain will be given to the Complainant on [transfer date].$t$),
($t$UDRP · Reply to panel on day 10$t$,$t$Re: [original subject line]$t$,$t$[Internal: WIPO includes the complainant's email address in its emails; ADR Forum does not always. Keep the Option that fits. Follow up twice (after 3 days and after 7 days) if the complainant does not answer; after that it is their responsibility to follow up. Delete this line.]

Hello,

We have not heard of an appeal being made for this case; therefore, we are ready to push the domain to the Complainant.

[Keep one Option line below, remove its marker and delete the other.]
[Option] Complainant, please create an account at Epik.com and REPLY HERE with the email address on file. We will remove the Registrar Lock and push the domain to your account.
[Option] Please provide us with the Complainant’s email address so we can reach out, and push the domain to an Epik account under them.$t$),
($t$Complainant · Abuse refund response$t$,$t$Followup on Refund Request$t$,$t$Hello,

Unfortunately, a refund isn't provided for cases like this. It is the Registrant's sole responsibility to pick the names they register. It's not Epik's fault if a name is picked that is somehow problematic.$t$),
($t$Legal · Court order or subpoena sent by email (Epik)$t$,$t$Re: [original subject line]$t$,$t$Hello,

Thank you for contacting Epik.com’s abuse team.

Unfortunately, Epik LLC does not accept Service of Process via email.

For proper service, the document must be addressed to the correct party and served at the Registered Agent address listed with the Secretary of State's website and it must be served using traditional methods. Such methods include via a process server or via certified mail.$t$),
($t$Legal · Data request or subpoena rejected (any entity)$t$,$t$Re: [original subject line]$t$,$t$At this time, [entity] does not accept service of process via email. Therefore, we are rejecting your attempt at service. For proper service the document must be served using traditional methods, such as via a process server or via certified mail. The document must be served at the registered agent address listed on the Secretary of State's website.$t$),
($t$Registrant · Complaint passed along (not the host)$t$,$t$Abuse Complaint received for your domain {{case.target}}$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]

Hello,

We are reaching out regarding an abuse complaint Epik received against your domain, {{case.target}}.

We are your Registrar, not your host; however, we are passing this along to you so that you are aware.

Complaint:
[Paste the complaint here.]$t$),
($t$Registrant · Email spam complaint$t$,$t$Abuse complaint against {{case.target}}$t$,$t$[Internal: send as high priority from your mail program. Delete this line.]

Hello,

We are reaching out regarding an abuse complaint Epik received against your domain {{case.target}}.

We are your Registrar, not your host; however, we are passing along this complaint to ensure you’re aware of it and are abiding by Epik.com Acceptable Use Policy (https://www.epik.com/terms/). If you have any questions, please let us know.

You may also wish to review the ICANN Registrar Stakeholder Group Guide to Registrar Abuse Reporting Practices (https://rrsg.org/wp-content/uploads/2020/03/Guide-to-Registrar-Abuse-Reporting-v1.8.pdf).

Complaint:
[Paste the spam and abuse report here.]$t$),
($t$Complainant · DMCA (we are not the host)$t$,$t$Re: [original subject line]$t$,$t$Hello,

We acknowledge the receipt of your complaint and appreciate your effort in maintaining the integrity of digital content.

However, it's important to clarify that DMCA takedown requests are specifically related to the content hosted on a website, not the domain name itself. As Epik is the Registrar, our role is primarily to manage domain names, not the content hosted under these domains. This means we do not have direct control over the content that appears on the websites associated with these domains.

For the resolution of your complaint, the appropriate party to contact would be the hosting provider. They are responsible for managing the website's content and servers. When a copyright holder, such as yourself, issues a DMCA takedown notice, it should be directed towards the hosting provider. Upon receipt of a valid DMCA notice, the hosting provider has a legal obligation to remove or disable access to the infringing material to avoid potential liability.

While we, as the Registrar, do not have the authority to take down the content, we have taken the step of notifying the Registrant of your complaint. This is the extent of our role in this process.

We hope this clarifies the procedure for you. Please direct your DMCA takedown request to the hosting provider to ensure the swift resolution of this matter.$t$),
($t$Registrant · Unwanted content (hate, racism, etc.)$t$,$t$Notice regarding your domain {{case.target}}$t$,$t$Hello,

At Epik, we are firm believers in the principle of freedom of speech. We understand and respect the importance of diverse viewpoints and the open exchange of ideas on the internet.

However, we also have a responsibility to ensure that the content hosted on our platform aligns with our company's values and policies.

After careful review, we have determined that the content associated with your domain, {{case.target}} is not in alignment with these values and policies.

As such, we have made the decision that we can no longer host this domain on our platform.

We are providing you with a notice period until [deadline, e.g. 0500 PST on Monday, May 26, 2025] to transfer your domain to another registrar. This one-week period is intended to allow you to initiate the transfer process without causing any interruption to your website's operation. Please note that we will not be extending this deadline.

If the domain is not transferred by the specified deadline, we will suspend the domain until such a time as the transfer to another registrar has been completed.

We understand that this may be an inconvenience, and we appreciate your cooperation in this matter. If you require any assistance with the transfer process, or if you have any questions or concerns, please do not hesitate to contact our support team.$t$),
($t$Complainant · Crypto investment fraud report (Netcraft)$t$,$t$Re: [original subject line]$t$,$t$Hello,

We acknowledge the receipt of your complaint regarding the domain {{case.target}} which you have identified as a potential platform for fraudulent cryptocurrency investments.

We understand your concerns about the site's alleged impersonation of brands and celebrities to promote potentially fraudulent cryptocurrency investments. We also note your observations about the site's use of fake news articles, cryptocurrency scam sign-up pages, and fake cryptocurrency giveaway pages, as well as its practice of tailoring content based on the visitor's country to enhance the scam's credibility.

We appreciate the additional information provided via the links to the incident reports on Netcraft. We will thoroughly investigate these claims and take appropriate action based on our findings.

However, to proceed with our investigation and potentially suspend the domain, we require evidence of actual fraudulent activity, not just potential fraud. This is to ensure that we are acting fairly and responsibly in accordance with our policies and procedures.

Please provide us with any additional evidence or information that demonstrates actual fraudulent activity associated with this domain. This could include, for example, testimonials from victims of the scam, financial records showing fraudulent transactions, or official reports from law enforcement or financial regulatory bodies.

We look forward to your response and assure you of our commitment to addressing this issue promptly and appropriately.$t$),
($t$Registrant · Malware complaint (suspension and account block)$t$,$t$Abuse complaint against {{case.target}} - Malware$t$,$t$Hello,

We are writing to inform you about a serious issue concerning your domain, {{case.target}}. We have received a complaint alleging that this domain is involved in the distribution of malware.

Epik maintains a strict policy against the distribution of malware, as outlined in our Terms of Service Acceptable Use Policy, section 8(c)xi. This policy explicitly states that users are prohibited from using our site or services in a manner that "contains viruses, Trojan horses, worms, time bombs, corrupted files, or any other similar software or programs designed to, or capable of, disrupting, damaging, or limiting the functionality of any software or hardware."

In light of this complaint and in accordance with our policy, we have taken the necessary step of suspending your domain and blocking your account. This action is necessary to maintain the integrity and security of our platform and the wider internet community.

We understand that this may cause inconvenience, and we want to assure you that we are committed to helping you navigate this situation. Your remaining [number of remaining domains] domains are available for transfer. The list of these domains, along with their corresponding AuthCodes, can be found in the document attached to this email.
[Attach the domain and AuthCode list in your mail program. Delete this line.]

Please note that any additional accounts you create on our platform will be blocked and the domains will be subject to immediate suspension.

If you have any questions or require further clarification, please do not hesitate to contact us.$t$),
($t$Complainant · GDPR standard reply (registrar only)$t$,$t$Re: [original subject line]$t$,$t$Hello,

This is confirmation we have received your complaint.

Epik LLC acts solely as the domain name registrar for {{case.target}}. As the registrar, we are responsible for maintaining the registration records in accordance with ICANN policies and our Registrar Accreditation Agreement. We do not host, control, or manage the content, data processing activities, servers, or operations of the website associated with this domain.

The website at {{case.target}} appears to be hosted via [hosting provider], based on publicly available technical data. Issues related to the site's content, data processing practices, compliance with data protection laws (including UK GDPR), or handling of data subject rights requests fall under the responsibility of the website operator/registrant and/or their hosting provider (in this case, [hosting provider]).

As such, Epik will not take action in this instance as the concerns raised do not appear to involve violations of our Terms of Service, ICANN rules regarding domain registration accuracy, or other registrar-specific obligations.$t$)
)
INSERT INTO letter_templates (name, subject, body, active)
SELECT name, subject, body, true FROM seed
WHERE NOT EXISTS (SELECT 1 FROM letter_templates t WHERE lower(t.name) = lower(seed.name));
