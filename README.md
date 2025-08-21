# KQL Investigation

## Objective
Leverage the Kusto Query Language (KQL) and threat intelligence to investigate and validate potential incidents targeting a fictitious industrial defense organization. <a href="https://kc7cyber.com/go/titan">KC7 Cyber Case - Titan Shield</a>


## Skills Learned
- Investigated potential incidents using the Kusto Query Language (KQL)
- Identified Indicators of Compromise (IOCs) for effective incident scoping
- Accelerated investigation through the use of threat intelligence to understand attacker tactics and techniques
  

## Tools Used
- Kusto Query Language (KQL)
- Azure Data Explorer (ADX)
- Microsoft Defender XDR (Threat Intel)


## Steps

Titan Shield’s most critical project, Project Omega, has led the defense organization to become a prime target for nation-state threat actor groups! In this case from KC7, I utilize the Kusto Query Language (KQL) and insight from Microsoft Defender XDR to scope and investigate the actions of two such actors aiming to access the defense system’s plans.

As with other KC7 Cyber cases, I have the following tables to work with as I investigate.

<img width="975" height="592" alt="image" src="https://github.com/user-attachments/assets/365825b2-c726-4390-a2a4-1a5a96e8cbf8" />

### Incident 1 - Malicious Tank Game

The investigation begins with an employee, James Douglas, noting his computer’s odd behavior after installing a new game, DeTankWar. He heard about the game through the social networking platform LinkedIn. I’m asked to examine James’ device. First, however, I need to know which system he uses. I’ll query the Employees table and use the “where” command to obtain only the relevant results.

<img width="975" height="558" alt="image" src="https://github.com/user-attachments/assets/6e8ea43b-e53d-4468-8dc2-9e3c070b81bc" />

 
James is the Lead Defense Engineer at Titan Shield. His computer’s hostname is “UB9I-DESKTOP,” which has an IP address of 10.10.0.10.
Great! Now that I know which computer he uses, I can find the game. As suggested, I will search in the FileCreationEvents table. First, I’ll use the “take” command to pull a few random records from this table so that I can filter on the proper field names. 

<img width="975" height="275" alt="image" src="https://github.com/user-attachments/assets/0b1c4ce5-8503-406c-a847-ccc489e4aedd" />

I filter on the “hostname” and “filename” fields to search for DeTankWar, using the “where” command. Azure Data Explorer (ADX) recommends the use of “has” for comparison above “contains” to increase performance.

<img width="975" height="525" alt="image" src="https://github.com/user-attachments/assets/adb1c8d2-04ac-45ba-b676-fceb06f8cc9b" />

One record is returned. I take special note of the timestamp, as this may be the start for creating a timeline of a potential incident! If I suspect that this program may be malicious, I can use the logs in ADX that occurred after 7/9/2024, 2:59:23 PM to examine the system’s behavior. This record also contains the SHA-256 hash of the file “DeTankWar.exe.” This may prove to be a useful scoping technique, as the hash should be the same if the same file was downloaded by other users. However, threat actors are aware of this technique and may attempt to alter a malicious file so that the hash is changed to evade detection by tools and analysts.

At this point in the investigation, I’m prompted to utilize threat intelligence to answer whether this file/executable is malicious. Unfortunately, I do not have access to the Microsoft Defender XDR platform due to having a personal Microsoft account only. However, based off the screenshot provided, this part of the platform (Intel Explorer) appears to be like VirusTotal, a site where one can specify a hash to determine whether a file has a malicious reputation. Running the hash through threat intel shows a "score" of 100 and a description of "Moonstone Sleet." This is likely the name of a threat actor group.

<img width="1022" height="429" alt="image" src="https://github.com/user-attachments/assets/b954b572-92cf-491e-99bf-36c9df4138fc" />

####  Threat Actor Profiling

The next prompt confirmed that Moonstone Sleet is the associated threat actor group. There is even an article posted specifying that this North Korean threat actor group uses “DeTankWar” as malware. The associated MITRE ATT&CK techniques and tactics are also listed.

As per the next screenshot from Microsoft Defender XDR, Moonstone Sleet targets multiple industries, including the defense industry. Their motivations include espionage and financial gain. Interestingly, Moonstone Sleet’s TTPs are closely aligned with those of another threat actor known as Diamond Sleet.

I will continue gathering information about Moonstone Sleet, narrowing my focus to their “malicious tank game” campaign. The threat actor was first observed using this technique in February 2024. This program is used an initial access mechanism for Moonstone Sleet, allowing them to pivot to other targets and cause damage. The game often spreads through email or social media messaging.

DeTankWar claims to be available on Windows, Linux, and macOS. A screenshot of a phishing email from Moonstone Sleet is also shown in the threat intelligence overview. Moonstone Sleet often impersonates an investment or software development company to trick individuals into installing the malware. A link to the “project” for which the threat actor is asking for development assistance with or financial investment for is present.

#### Threat Confirmed, Scope and Examine Threat Actor Activities

I am prompted to use the domain name of "detankwar.com" to see if there were any associated phishing emails sent to Titan Shield employees! I originally tried filtering on the sender field, but no emails were sent from a detankwar.com email address. Filtering on the “link” field instead reveals a total of 6 emails targeting different employees, including James Douglas. All the emails are sent from “founder@ccwaterfall.com.”
<img width="975" height="450" alt="image" src="https://github.com/user-attachments/assets/71b2e89d-0a2b-4f51-aa3e-a0cba6c93b11" />

 
There are total of 6 unique recipients. If I had hundreds or thousands of emails in the results, we would instead want to use the “distinct” command to get only unique recipients. It’s possible that the employees targeted have similar roles at Titan Shield, as per KC7. This would require me to gather information from both the Email and Employees tables. With my current knowledge of KQL, I could use a “let” statement to define a variable and then use that information in a second query, like so:
<img width="975" height="519" alt="image" src="https://github.com/user-attachments/assets/47dbc4b0-9aea-4f0f-897d-f6bece26e4bd" />

 
However, KC7 recommends running the following command instead, which involves writing a join.
<img width="975" height="564" alt="image" src="https://github.com/user-attachments/assets/9d88f94c-999c-4d00-8264-722bcd89b573" />

This approach is neater, and very similar to how joins are constructed in SQL. Going forward, I will learn more about joins. The targeted employees all work in engineering at Titan Shield.


From the screenshot of the threat intelligence article, I learned that Moonstone Sleet distributes the DeTankWar “game” as a ZIP archive. DeTankWar.exe may also be called delfi-tank-unity.exe. I also see that there are two notable dynamic-link library files (DLLs) associated with the malware. More potential IOCs to use for incident scoping.

<img width="975" height="461" alt="image" src="https://github.com/user-attachments/assets/9f037c93-99e8-4534-b89c-003e6ddfdb06" />

 
If I search using “in” only, no results appear. A quick look at the <a href="https://learn.microsoft.com/en-us/kusto/?view=microsoft-fabric">KQL documentation on Microsoft’s website</a> reveals that the “in~” operator, as used in the recommended query, is used to perform a case-insensitive search. Now the query returns 6 results for 6 unique systems, all of which have the “UnityPlayer.dll” DLL installed. The SHA-256 hash of the DLL was fed into the XDR platform to obtain threat intelligence. Again, I see that this DLL is associated with Moonstone Sleet.

KC7 now pivots to detecting C2 domains associated with Moonstone Sleet, gleaned from threat intelligence. The suggested query introduces me to the "has_any" operator. It appears to function like an OR statement, but without the extra typing. I also learn that the threat actor uses the curl command to send data from the victim to the C2 domain.
<img width="975" height="456" alt="image" src="https://github.com/user-attachments/assets/ff7a151a-c5a3-412e-96e6-cbca6af33f79" />
(Note I’ve slightly rewritten the query so that both domain names would be visible in the screenshot.)


Again, I have 6 query results. The threat actor appears to store the data to be exfiltrated in C:\ReadyToGo\TopSecret.zip, which is sent via FTP. That is helpful info for scoping, and I may want to look at firewall logs to review the FTP traffic leaving Titan Shield’s internal network to inform an incident timeline. The attacker’s FTP credentials for the site also appear to be in the full command line, with a username of “exfil” and a password of “tankpass”.


Next I’m prompted to discover more about the contents of the TopSecret.zip. The FileCreationEvents table came to mind first. However, if I query that table, I see only that the file was created (by 7zip.exe) and not the contents. Instead, as per the suggested query, I need to query the ProcessEvents table, as the files that went into the ZIP archive must be specified when creating the file.
<img width="975" height="508" alt="image" src="https://github.com/user-attachments/assets/ea46e6a0-7fb3-48ca-9e00-88fbbeee7e90" />

I modified the query to select only the timestamp and process_commandline fields. We can see that everything in the C:\StagingArea\  folder on each system was what was archived. To find the contents of that folder, I am prompted to again check ProcessEvents.
<img width="975" height="270" alt="image" src="https://github.com/user-attachments/assets/3cc567da-6f19-4df9-87eb-c128f6a18397" />

It appears that information about Project Omega was stolen from a company share! This certainly needs to be escalated to the IR team.


### Incident 2 - Social Engineering/Romance Scheme

At a different time, an alert is received from an Endpoint Detection and Response (EDR) solution, signifying that the discovery command “whoami” has been run on a system. While the alert has raised false positives, it is worth investigating to see if a system has been compromised. The alert states that the user involved is “chtaylor.”
Running the following command, I obtain that user’s computer hostname and IP address from the Employees table.
<img width="975" height="348" alt="image" src="https://github.com/user-attachments/assets/11e58681-d431-462f-8eaf-18ed755b25ae" />

Christopher Taylor’s computer is IL5M-DESKTOP (10.10.0.79). Now, I’m prompted to gather more information about when this command was run on the computer. I modified the suggested query to return only the timestamp, process_commandline, and hostname fields.
<img width="975" height="305" alt="image" src="https://github.com/user-attachments/assets/13eaaab9-7147-4a8d-89b4-7a74d672e303" />


“Whoami” was run on 7/20/2024 at 3:58:19 AM. Odd time for that to run. But perhaps more concerning, it appears that a file called Logs.txt is being created in the temp directory! It seems that someone is attempting to enumerate the computers and usernames in Titan Shield’s internal network.
I’m prompted to see if similar commands were run on that host. The suggested query introduces me to the “has_all” operator, which acts similar to an AND statement. (I added the “distinct” line.)
<img width="975" height="455" alt="image" src="https://github.com/user-attachments/assets/455304ce-1359-4113-900d-757d7948aa89" />

39 total "discovery" commands were run! It appears that someone is enumerating this system in detail, including recording what type of antivirus is being used.
Pinging of multiple sites was shown in the results. I edited the above query to see only the pings, which yields a total of 5 records. The Russian email provider I was asked to find is yandex.com.
<img width="975" height="286" alt="image" src="https://github.com/user-attachments/assets/46b6f766-67f5-41f8-b57b-d22e2ac59235" />

A total of 7 queries were made to wmic.exe to get more information about the system. Scrolling to the last result, I see the request to see the software that is installed: 
<img width="975" height="456" alt="image" src="https://github.com/user-attachments/assets/7ace184d-3918-479f-a7ec-13105d6284b0" />

The temp folder location is suspicious enough to validate as an incident in my opinion, but I am asked to ensure that Christopher’s job is not to run these commands.
<img width="858" height="441" alt="image" src="https://github.com/user-attachments/assets/94ed7b3e-7f3b-4d3a-846d-2dfbb7688146" />


Since he is a network engineer, this may be normal. However, I’m asked to see if any other users were running these commands.
<img width="975" height="222" alt="image" src="https://github.com/user-attachments/assets/44216d29-ffa8-4765-b259-a0547e9b7689" />

Wow, 663 results! Are they all associated with a network engineer or script running these commands? Adding a distinct clause shows that there are 15 computers included in the results. Let's see who these systems belong to and what their roles are. I’m using a variable to hold the hostnames I retrieved and using them to query the Employees table.
<img width="866" height="774" alt="image" src="https://github.com/user-attachments/assets/6425cbd4-65e9-4d3a-b07e-cc6c68afab61" />

All the employees work in Network Engineering. In this fictious scenario, I ask the network engineering manager if this is standard, but he does not recognize this activity. Furthermore, none of the engineers say they have been running these commands! At this point, I’d be certain that this is an incident. However, it is helpful for analysts to provide as much information as possible prior to escalating to incident response. I’m asked to drill deeper into what was occurring on Christopher Taylor’s computer.
<img width="975" height="303" alt="image" src="https://github.com/user-attachments/assets/7732ccb8-0868-4e2c-8dcf-e97ffedfb7a7" />

The first suspicious command was run on 7/17/2024 at 10:47:43 AM. KC7 states that a suspicious macro was run right before the above command. I’ll limit the results by timestamp to see only the logs from 7/17.
<img width="975" height="417" alt="image" src="https://github.com/user-attachments/assets/2441e59b-3122-4601-8585-56f53e26912f" />

The macro is called C:\temp\macro.xlsm and was executed immediately after opening and enabling macros for C:\Users\chtaylor\Downloads\New_Diet_Plan_For_My_Love.xlsx. The "process_name" associated with the Excel file is Edge.exe.
<img width="975" height="267" alt="image" src="https://github.com/user-attachments/assets/ae9fa0c4-f3b9-48dd-b0fa-08b2c77352c9" />

Since the file was downloaded from the internet, I’m prompted to look through the OutboundNetworkEvents table. I search for the file name in the “url” field. I’ve also narrowed the results to return only what originated from Christopher’s machine.
<img width="975" height="434" alt="image" src="https://github.com/user-attachments/assets/416c7251-caf1-4b94-bc0e-84d5d337571f" />

The file was downloaded from healthylifestyle.com. Have other machines interacted with this site?
<img width="975" height="259" alt="image" src="https://github.com/user-attachments/assets/64f43861-aa2d-41c8-aec2-cc05c0890ff8" />

One other system – and another file that seems like it could be suspicious. KC7 says I look through the logs but don’t see any similar search results that Christophe initiated:
<img width="975" height="392" alt="image" src="https://github.com/user-attachments/assets/65e36abd-7301-4323-b19e-d43ad1e10569" />

Instead, I'm asked to search through emails.
<img width="975" height="261" alt="image" src="https://github.com/user-attachments/assets/e49788c6-bd31-47c4-83d9-097a14c9781c" />

2 emails are returned, both from Marcella Flores. One to Christopher Taylor, and the other to William Davis. Christopher said he was expecting this email from someone he met online and has a romantic interest in. She asked him to fill out the spreadsheet and return it “to help him with his health goals.” More research into “Marcella” and the emails she’s been sending.
<img width="975" height="242" alt="image" src="https://github.com/user-attachments/assets/dba1471a-edf6-4296-873b-a975a29af4a5" />

She has sent a total of 13 emails, beginning on 7/7 and the last on 7/29. The links include not only the site I was already aware of, but also yogalifestyle.com and outlook-services.com. The more refined query KC7 recommends is shown below:
<img width="975" height="236" alt="image" src="https://github.com/user-attachments/assets/0dff07b0-117e-4dff-9044-347192124d28" />

The “extend” command is new to me, as well as the dot notation to pull only parts of the value (link) out – like PowerShell’s dot notation for objects. Regardless, I have a total of 3 domains to investigate.

As KC7 points out, threat intelligence can help with attribution. Unfortunately, I do not access to the platform, and Google searching did not reveal any definite answers. Since I could not access it, I used the hint/answer provided by KC7 – <a href="https://www.microsoft.com/en-us/security/security-insider/threat-landscape/crimson-sandstorm">Crimson Sandstorm</a>. They are an Iranian threat actor group that utilizes social engineering to target companies like Titan Shield. Their goal is to target national defense through supply chain attacks via companies like Titan Shield.

Now to find which IP addresses these domains resolve to!
<img width="975" height="214" alt="image" src="https://github.com/user-attachments/assets/bec4099a-9df5-4971-bbbd-fe7803cb96ad" />

2 different IP addresses. Next I’m prompted to look for reconnaissance attempts prior to the attack. I can find that information in the InboundNetworkEvents table:
<img width="975" height="347" alt="image" src="https://github.com/user-attachments/assets/7a893393-4cea-4ea0-b2f6-3da9b1076c0e" />

47 different logged requests are returned. The URL field reveals that Crimson Sandstorm was searching to discover Titan Shield’s defense contracts, employees’ social media accounts, product and software information, and information about specific employees that was posted on the Titan Shield website.

To find out which social media platform was being used to target the employees, I attempted to see which social media sites were visited by Titan Shield employees, as well see if any emails from LinkedIn, etc were sent to the employees stating that a message was received from “Marcella.” No relevant results, unfortunately.

After playing around with the query and different tables for a bit, it occurred to me to check the referrer in the InboundNetworkEvents! And sure enough, I see three unique referrers, one of which is LinkedIn:
<img width="975" height="466" alt="image" src="https://github.com/user-attachments/assets/42c3e874-9405-4b14-9dfd-26f92f9aef34" />

Based on the threat intelligence article, I know that Crimson Sandstorm commonly exfiltrates data. A common mechanism for exfiltration is to use the curl command. Let’s check the ProcessEvents table for the affected computers to see if any of them ran curl. A few of the computers did. However, we retrieved 85 records. If I narrow to only unique “process_commandline” values, I see 5 results. None of them appear to be data exfiltration, so the threat actor must have used a different mechanism. I also review the OutboundNetworkEvents and FileCreationEvents tables.
<img width="975" height="511" alt="image" src="https://github.com/user-attachments/assets/57982dc1-94e2-45be-90f6-0525ac0d1e3e" />

I took a hint from KC7 and will check the Emails table.  I wrote a query with multiple variables to obtain the data I needed.
<img width="975" height="538" alt="image" src="https://github.com/user-attachments/assets/0124c1f2-54af-4557-812d-9ea1ad00652f" />
Scrolling down, I see that David Jackson’s email address was used to exfiltrate the data! These emails were sent on August 4 to exfilbucket93@gmail.com. 

What else has been occuring on David's machine? His IP address can be found in the Employees table.
<img width="975" height="397" alt="image" src="https://github.com/user-attachments/assets/ed2acd32-ebe3-4f33-8d1c-b511ce790019" />

Now to determine when David Jackson made a Google search about disabling EDR alerts. That can be found in the OutboundNetworkEvents table.
<img width="975" height="505" alt="image" src="https://github.com/user-attachments/assets/9e8efe1a-0a6f-4f85-b5a5-23a305c58306" />

David performed that search on August 3 at 7:09 AM. Next I’m asked to discover which days David’s girlfriend does not talk to him . . . Maybe another Google search, or I’ll look more at emails being sent.
<img width="975" height="353" alt="image" src="https://github.com/user-attachments/assets/e0524dfb-8fbd-4fd1-a21e-4c3b16cc73dc" />

“Marcella” does not talk to him on Thursdays or Fridays, evidently. To find the total number of Google searches he made (in the available dataset), I will again query the OutboundNetworkEvents table.
<img width="975" height="352" alt="image" src="https://github.com/user-attachments/assets/eaa0dde6-1df3-4945-88b9-595e2f373a21" />

David ran a total of 6 Google searches. This brings us to the end of my part of the investigation as a Tier 1 analyst. Now that both scenarios have been validated as true incidents, it’s time to hand off to the incident response team.

## Final Thoughts & Recommendations

This case introduced me to some more capabilities of KQL, including joins and more comparison operators. I also continued to refine my investigative skills, learn more about threat intelligence and attacker techniques, and identify IOCs.

To prevent such incidents in the future, I would highly recommend implementing application allowlisting to prevent unauthorized programs like DeTankWar from running, as well as gathering logging information on which programs have been allowed/prevented from running. The employees who were targeted would benefit from receiving more training on identifying social engineering techniques. Also, an AUP (Acceptable Use Policy) should be established and/or edited to ensure that employees understand that games and personal communications should be kept to their personal devices, rather than installed and used on company devices.


## Reference Materials

<a href="https://www.microsoft.com/en-us/security/security-insider/threat-landscape/crimson-sandstorm">Microsoft Article about Crimson Sandstorm</a>

<a href="https://learn.microsoft.com/en-us/kusto/?view=microsoft-fabric">Microsoft KQL Documentation</a>

