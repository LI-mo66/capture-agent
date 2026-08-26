# 流量识别规则编写说明

> **来源**：中国科学院计算技术研究所  
> **原始版本**：1.0（2009年9月）→ 最新 2.0（2023年6月）  
> **整理日期**：2026年7月

---

## 修改记录

| 版本 | 修改人 | 日期 | 更改内容 |
|------|--------|------|----------|
| 1.0 | 郑红霞 | 2009-9 | 初始版本 |
| 1.1 | 郑红霞 | 2010-12 | 增加 `addoutport` 规则 |
| 1.2 | 郑红霞 | 2011-1-14 | 增加 `http_offset`、`http Content-Length` 匹配规则 |
| 1.3 | 郑红霞 | 2012-06-27 | 增加规则参数限制 |
| 1.4 | 郑红霞 | 2012-12-26 | 增加规则版本信息 |
| 1.5 | 郑红霞 | 2013-1-9 | 增加缓冲区匹配规则 |
| 1.6 | 郑红霞 | 2014-8-13 | 增加 `addportdip`、`addoutportsip`、`noletter`、`http`、`http_ref`、`http_agent`、`http_hdr`、`ipv6` 规则 |
| 1.7 | 刘少儒 | 2017-11-29 | 增加 `ssl_server` 规则 |
| 1.8 | 田利荣 | 2018-9-30 | 增加规则注意事项 |
| 1.9 | 陈海敏 | 2019-1-23 | 对数据包长规则补充说明 |
| 2.0 | 田利荣 | 2023-6-21 | 添加说明信息 |

---

## 目录

- [一、语法符号说明](#一语法符号说明)
- [二、基本文件格式](#二基本文件格式)
  - [1. 识别规则脚本文件 `*.xml`](#1-识别规则脚本文件xml)
  - [2. `protocol.txt` 文件](#2-protocoltxt-文件)
  - [3. `protocol_list.lst` 文件](#3-protocol_listlst-文件)
- [三、识别规则格式](#三识别规则格式)
  - [1. type 规则](#1-type-规则)
  - [2. 端口规则](#2-端口规则)
  - [3. 状态规则](#3-状态规则)
- [四、子规则格式](#四子规则格式)
  - [1. 字节匹配规则](#1-字节匹配规则)
  - [2. 字符串匹配规则](#2-字符串匹配规则)
  - [3. IP 地址匹配规则](#3-ip-地址匹配规则)
  - [4. 包长匹配规则](#4-包长匹配规则)
  - [5. 数值-包长匹配规则](#5-数值-包长匹配规则)
  - [6. 相同数据匹配规则](#6-相同数据匹配规则)
  - [7. URL 匹配规则](#7-url-匹配规则)
  - [8. 端口匹配规则（子规则）](#8-端口匹配规则子规则)
  - [9. HTTP Content-Length 匹配规则](#9-http-content-length-匹配规则)
  - [10. 缓冲区匹配规则](#10-缓冲区匹配规则)
  - [11. HTTP_REF 匹配规则](#11-http_ref-匹配规则)
  - [12. HTTP_AGENT 匹配规则](#12-http_agent-匹配规则)
  - [13. HTTP_HDR 匹配规则](#13-http_hdr-匹配规则)
  - [14. HTTP 匹配规则](#14-http-匹配规则)
  - [15. IPv6 地址匹配规则](#15-ipv6-地址匹配规则)
  - [16. ssl_server 匹配规则](#16-ssl_server-匹配规则)
  - [17. bundleId 匹配规则](#17-bundleid-匹配规则)
- [五、编写规则注意事项](#五编写规则注意事项)
- [六、优先级说明](#六优先级说明)

---

## 一、语法符号说明

| 符号 | 含义 |
|------|------|
| **黑体字** | 关键字，必须出现的固定格式 |
| *斜体字* | 变量，根据具体情况设置内容的描述项说明 |
| `[ ]` | 括号中内容出现零次到一次（可选） |
| `{ }` | 括号中内容出现一次到多次（可重复） |
| `\|` | 用该符号连接的各项仅出现一项（互斥选择） |
| `( )` | 与 `\|` 配合使用，表示括号内整体为一项 |

---

## 二、基本文件格式

识别规则采用类 HTML 语言描述，每个协议/应用对应一个 `*.xml` 文件。另外有两个附属文件：

- `protocol.txt`：描述协议/应用 ID 与名称的对应关系
- `protocol_list.lst`：所有识别规则脚本路径的列表文件

### 1. 识别规则脚本文件 `*.xml`

#### 描述格式

```xml
<?xml version="1.0" encoding="UTF-8"?>
<协议/应用名>
    <version>文件版本号</version>
    <id>协议/应用ID</id>
    [<tcp>
        {端口规则 | type规则 | 状态规则}
    </tcp>]
    [<udp>
        {端口规则 | type规则 | 状态规则}
    </udp>]
</协议/应用名>
```

#### 描述说明

- `<tcp>…</tcp>`：匹配 TCP 数据包的规则
- `<udp>…</udp>`：匹配 UDP 数据包的规则
- **协议/应用名**：以英文字母开头的字符串，长度 ≤ 20 个字符
- **文件版本号**：一般为规则文件生成或最后修改的日期（如 `121206`）
- **协议/应用 ID**：正整数，< 6400
- 每个脚本文件对应唯一的协议/应用名和 ID
- **文件中规则不能为空**

#### 描述示例（DNS）

```xml
<?xml version="1.0" encoding="UTF-8"?>
<dns>
    <version>121206</version>
    <id>6</id>
    <tcp>
        <port>
            <single>53</single>
        </port>
    </tcp>
    <udp>
        <port>
            <single>53</single>
        </port>
        <type value="1">
            <priority>1</priority>
            <min_plen>12</min_plen>
            <max_plen>1380</max_plen>
            <port>
                <start>53</start>
                <end>53</end>
            </port>
            <string>
                <content>0x00 01</content>
                <offset>4</offset>
                <string_length>2</string_length>
            </string>
        </type>
    </udp>
</dns>
```

---

### 2. `protocol.txt` 文件

#### 描述格式

```
{协议/应用ID{空格符}协议/应用名换行/回车符}
```

#### 描述说明

协议/应用 ID 应与各脚本文件中的一致，协议/应用名是显示在系统界面上的名称。

#### 描述示例

```
1       bgp
2       ciscovpn
```

---

### 3. `protocol_list.lst` 文件

#### 描述格式

```
number: 脚本文件总数
{以protocol_list.lst文件所在目录为基准目录的脚本文件路径换行/回车符}
version: 文件版本号
```

#### 描述示例

```
number:2
protocol_identifier_xml_file/bank_app/ccb.xml
protocol_identifier_xml_file/media_app/ku6.xml
version:121206
```

---

## 三、识别规则格式

### 1. type 规则

#### 描述格式

```xml
<type value="type ID">
    <priority>优先级数值</priority>
    [<possible></possible>]
    ( <min_plen>最小包长值</min_plen>
      <max_plen>最大包长值</max_plen> )
    | ( <payload_length>包长值</payload_length> )
    {子规则}
    [<addport>[ftp]</addport>]
    [<addoutport></addoutport>]
    [<addportdip></addportdip>]
    [<addoutportsip></addoutportsip>]
</type>
```

#### 描述说明

| 元素 | 说明 |
|------|------|
| `type value` | type ID，非负整数。每个脚本文件的 tcp/udp 规则中不能重复，数量不受限 |
| `priority` | 优先级数值，正整数，**数值小优先级高** |
| `possible` | 标识该规则为**不确定规则**（possible 规则数值越大优先级越高） |
| `min_plen` + `max_plen` | 包长范围（指应用层数据长度，即 payload 长度，不含以太头/IP/传输层） |
| `payload_length` | 固定包长值 |
| `addport` | 将匹配报文的内网端口作为后续流匹配的端口规则 |
| `addport ftp` | 用于 FTP 被动模式数据传输识别 |
| `addoutport` | 将匹配报文的外网端口作为后续流匹配的端口规则 |
| `addportdip` | 匹配内网端口 + 外网 IP |
| `addoutportsip` | 匹配外网端口 + 内网 IP |

> **核心逻辑**：type 规则由一到多个子规则组成，**所有子规则都匹配，整个 type 规则才算匹配**（AND 关系）。

#### 描述示例

```xml
<type value="1">
    <priority>1</priority>
    <min_plen>61</min_plen>
    <max_plen>1460</max_plen>
    <url>
        <content>sina.com.cn</content>
        <length>11</length>
    </url>
    <addport></addport>
</type>
```

---

### 2. 端口规则

> 端口规则与 type 规则是**平行关系**，区别于 type 内部的"端口子规则"。

#### 描述格式

```xml
<port>
    [<possible></possible>]
    { ( <single>端口值</single> )
    | ( <group>
          <start>起始端口值</start>
          <end>终止端口值</end>
        </group> ) }
</port>
```

#### 描述说明

- 匹配数据包的**源端口或目的端口**
- `<possible>`：标识为不确定规则
- `<single>`：单个端口
- `<group>`：端口范围

#### 描述示例

```xml
<port>
    <single>80</single>
    <group>
        <start>100</start>
        <end>105</end>
    </group>
</port>
```

---

### 3. 状态规则

用于匹配**连续的数据包**（多包状态机）。

#### 描述格式

```xml
{<type value="type ID">
    <priority>优先级数值</priority>
    [<possible></possible>]
    ( <min_plen>最小包长值</min_plen>
      <max_plen>最大包长值</max_plen> )
    | ( <payload_length>包长值</payload_length> )
    <statu>
        <pre_statu>NO_STATUS | 状态名</pre_statu>
        <finalstatu>0 | 1</finalstatu>
        <identifier_statu>状态名</identifier_statu>
    </statu>
    {子规则}
    [<addport>[ftp]</addport>]
    [<addoutport></addoutport>]
</type>}
```

#### 描述说明

| 元素 | 说明 |
|------|------|
| `pre_statu` | 前一个状态。`NO_STATUS` 表示初始状态 |
| `finalstatu` | `0` = 非终止状态，`1` = 终止状态 |
| `identifier_statu` | 当前状态名，**所有规则脚本范围内唯一**，长度 ≤ 20 字符 |

#### 描述示例

```xml
<!-- 状态0：初始状态，包长为0 -->
<type value="1">
    <priority>1</priority>
    <payload_length>0</payload_length>
    <statu>
        <pre_statu>NO_STATUS</pre_statu>
        <finalstatu>0</finalstatu>
        <identifier_statu>HTTPTS0</identifier_statu>
    </statu>
    <length>
        <start>0</start>
        <end>0</end>
    </length>
    <byte>
        <content>0x10</content>
        <offset>3013</offset>
    </byte>
</type>

<!-- 状态1：接收到大包，终止状态 -->
<type value="2">
    <priority>1</priority>
    <min_plen>1380</min_plen>
    <max_plen>1460</max_plen>
    <statu>
        <pre_statu>HTTPTS0</pre_statu>
        <finalstatu>1</finalstatu>
        <identifier_statu>HTTPTS1</identifier_statu>
    </statu>
    <length>
        <start>1380</start>
        <end>1460</end>
    </length>
    <byte>
        <content>0x10</content>
        <offset>3020</offset>
    </byte>
</type>
```

---

## 四、子规则格式

子规则是 type 规则内部的匹配条件，**所有子规则必须同时满足**。

---

### 1. 字节匹配规则

#### 描述格式

```xml
<byte>
    <content>十六进制数值</content>
    <offset>偏移</offset> | <http_offset>http偏移</http_offset>
</byte>
```

#### 描述说明

匹配数据包中的**单个字节**。

| offset 取值 | 含义 |
|-------------|------|
| ≥ 3000 的正整数 | 从 TCP/UDP **报头**部分开始的偏移（报头首字节 = 3000） |
| 其他非负整数 | 从 TCP/UDP **数据**部分开始的偏移（数据首字节 = 0） |
| 负整数 | 从数据包**尾部**开始的偏移（尾部首字节 = -1） |
| `http_offset` | 从 HTTP 数据部分开始的偏移（HTTP 报头之后首字节 = 0） |

#### 描述示例

```xml
<byte>
    <content>0x00</content>
    <offset>0</offset>
</byte>
```

> ⚠️ **注意**：此规则需要在符合长度的报文中进行全部搜索，容易误识别。建议优先级设置为 **4**，特殊情况特殊处理。

---

### 2. 字符串匹配规则

#### 描述格式

```xml
<string>
    [<not></not>]
    <content>数值</content>
    <offset>偏移</offset> | <http_offset>http偏移</http_offset>
    <string_length>字符串长度</string_length>
    [<noletter>both | left | right</noletter>]
    [<nodigit>both | left | right</nodigit>]
</string>
```

#### 描述说明

匹配数据包中的**一个字符串**。数值可以是**十六进制**（如 `0x00 00`）或 **ASCII 码**（如 `: Keep-Alive`）形式。

| 元素 | 说明 |
|------|------|
| `not` | 匹配的字符串**不等于**指定数值 |
| `noletter` | 字符串左边/右边/两边为**非字母** `[a-z A-Z]` |
| `nodigit` | 字符串左边/右边/两边为**非数字** `[0-9]` |
| `string_length` | 字符串以字节为单位的长度，≤ 256 |
| offset = `2000` | **不指定偏移**，在 TCP/UDP 数据部分全文搜索 |

> offset 正负规则同"字节匹配规则"。

#### 描述示例

```xml
<!-- 例1：十六进制匹配 -->
<string>
    <not></not>
    <content>0x00 00</content>
    <offset>4</offset>
    <string_length>2</string_length>
</string>

<!-- 例2：ASCII 匹配 + 字母/数字边界约束 -->
<string>
    <content>: Keep-Alive</content>
    <offset>2000</offset>
    <string_length>12</string_length>
    <noletter>both</noletter>
    <nodigit>both</nodigit>
</string>
```

> ⚠️ **注意**：此规则需要在符合长度的报文中进行全部搜索，容易误识别。建议优先级设置为 **4**，特殊情况特殊处理。

---

### 3. IP 地址匹配规则

#### 描述格式

```xml
<ip>
    <dir>both | in | out</dir>
    ( <start>起始IP地址</start>
      <end>终止IP地址</end> )
    | ( <self>IP地址</self>
        <netmask>子网掩码</netmask> )
</ip>
```

#### 描述说明

| 元素 | 说明 |
|------|------|
| `dir` | `in` = 内网地址，`out` = 外网地址，`both` = 不区分 |
| `start` + `end` | IP 范围（相同时表示单个 IP） |
| `self` + `netmask` | IP + 子网掩码形式 |

#### 描述示例

```xml
<!-- 范围形式 -->
<ip>
    <dir>both</dir>
    <start>202.108.88.8</start>
    <end>202.108.88.8</end>
</ip>

<!-- 掩码形式 -->
<ip>
    <dir>in</dir>
    <self>202.108.88.8</self>
    <netmask>255.255.255.255</netmask>
</ip>
```

---

### 4. 包长匹配规则

#### 描述格式

```xml
<length>
    <start>起始包长值</start>
    <end>终止包长值</end>
</length>
```

#### 描述说明

匹配数据包的包长（应用层数据长度，不含以太头/IP/传输层）。起始值 = 终止值时表示单一包长。

#### 描述示例

```xml
<length>
    <start>1380</start>
    <end>1460</end>
</length>
```

---

### 5. 数值-包长匹配规则

#### 描述格式

```xml
<content_length>
    <offset>偏移</offset>
    <byte_number>长度</byte_number>
    <differ_value>差值</differ_value>
</content_length>
```

#### 描述说明

匹配数据包特定位置的数值与包长的关系：**包长 - 指定偏移数值 = 差值**。

| 元素 | 说明 |
|------|------|
| `offset` | 从 TCP/UDP 数据部分开始的偏移（≥ 0） |
| `byte_number` | 数值的字节长度。`1`=单字节，`2`=双字节顺序，`4`=四字节，`10`=双字节**反序** |
| `differ_value` | 差值（正数），包长减去该位置数值 |

> **注意**：此处的包长指传输层 payload 部分的数据长度。

#### 描述示例

```xml
<content_length>
    <offset>1</offset>
    <byte_number>1</byte_number>
    <differ_value>5</differ_value>
</content_length>
```

---

### 6. 相同数据匹配规则

#### 描述格式

```xml
<content_content>
    <offset0>偏移1</offset0>
    <offset1>偏移2</offset1>
    <length>长度</length>
</content_content>
```

#### 描述说明

匹配**两段数据内容相同**的数据包。偏移从 TCP/UDP 数据部分开始。

#### 描述示例

```xml
<content_content>
    <offset0>10</offset0>
    <offset1>11</offset1>
    <length>1</length>
</content_content>
```

---

### 7. URL 匹配规则

#### 描述格式

```xml
<url>
    <content>内容</content>
    <length>长度</length>
    [<offset>偏移</offset>]
    [<noletter>both | left | right</noletter>]
</url>
```

#### 描述说明

匹配 HTTP 包中的 **Host（或 host）字段**在 `\r\n` 之前的值。

| 项目 | 说明 |
|------|------|
| 内容格式 | ASCII 码 |
| 长度 | ≤ 128 字符 |
| 偏移 | 支持 2000 / 正数 / 负数，默认从 `\r\n` 向前 |
| 特殊功能 | **优先级为 1 的 URL 规则**会自动匹配域名对应的 DNS，将 DNS 响应中的 IP 识别为指定应用 |

#### 描述示例

```xml
<url>
    <content>sina.com.cn</content>
    <length>11</length>
    <offset>2000</offset>
</url>
```

---

### 8. 端口匹配规则（子规则）

> 这是 type 规则内部的子规则，用于匹配端口范围。

#### 描述格式

```xml
<port>
    <start>起始端口值</start>
    <end>终止端口值</end>
</port>
```

#### 描述说明

匹配源端口或目的端口在起始值与终止值之间的数据包。相同时表示单一端口。

#### 描述示例

```xml
<port>
    <start>100</start>
    <end>105</end>
</port>
```

---

### 9. HTTP Content-Length 匹配规则

#### 描述格式

```xml
<http_content_length>
    [<offset>偏移</offset> | <http_offset>http偏移</http_offset>
     <byte_number>长度</byte_number>
     <differ_value>差值</differ_value>]
    [<min_http_length>最小长度值</min_http_length>]
    [<max_http_length>最大长度值</max_http_length>]
</http_content_length>
```

#### 描述说明

两种用法：

1. **数值关系匹配**：匹配特定位置数值与 HTTP Content-Length 字段的关系
   - 差值 = HTTP Content-Length 值 - 指定偏移处数值
   - `byte_number`：`1`/`2`/`4`/`10`（含义同数值-包长规则）

2. **范围匹配**：匹配 HTTP Content-Length 字段值在指定范围内

#### 描述示例

```xml
<http_content_length>
    <http_offset>1</http_offset>
    <byte_number>1</byte_number>
    <differ_value>5</differ_value>
    <min_http_length>0</min_http_length>
    <max_http_length>1460</max_http_length>
</http_content_length>
```

---

### 10. 缓冲区匹配规则

用于对指定数据包 payload 数据进行**存储、变更、匹配**操作。三种子规则可自由组合。

#### 描述格式

```xml
<!-- 存储 -->
<save_buffer>
    <buffer_offset>缓冲区偏移</buffer_offset>
    <payload_offset>数据包载荷偏移</payload_offset>
</save_buffer>

<!-- 变更 -->
<add_buffer>
    <buffer_offset>缓冲区偏移</buffer_offset>
    <add_value>数值</add_value>
</add_buffer>

<!-- 匹配 -->
<judge_buffer>
    <buffer_offset>缓冲区偏移</buffer_offset>
    <payload_offset>数据包载荷偏移</payload_offset>
    <width>长度</width>
</judge_buffer>
```

#### 描述说明

| 子规则 | 功能 |
|--------|------|
| `save_buffer` | 将 payload 指定偏移处**一个字节**的值存入缓冲区指定位置 |
| `add_buffer` | 将缓冲区指定位置的一个字节的数值**增加**指定数值 |
| `judge_buffer` | 判断 payload 指定偏移起的指定长度内容与缓冲区内容**是否相同** |

- `buffer_offset`：缓冲区偏移（≥ 0）
- `payload_offset`：数据包载荷偏移（≥ 0）
- `add_value`：要增加的数值（整数）
- `width`：比较的长度（正整数）

#### 描述示例

```xml
<save_buffer>
    <buffer_offset>0</buffer_offset>
    <payload_offset>2</payload_offset>
</save_buffer>
<add_buffer>
    <buffer_offset>1</buffer_offset>
    <add_value>1</add_value>
</add_buffer>
<judge_buffer>
    <buffer_offset>0</buffer_offset>
    <payload_offset>2</payload_offset>
    <width>2</width>
</judge_buffer>
```

---

### 11. HTTP_REF 匹配规则

#### 描述格式

```xml
<http_ref>
    <content>内容</content>
    <length>长度</length>
    [<offset>偏移</offset>]
    [<noletter>both | left | right</noletter>]
</http_ref>
```

#### 描述说明

匹配 HTTP 包的 **Referer 字段**在 `\r\n` 之前的值。内容为 ASCII 码，偏移可选（支持 2000 / 正数 / 负数），默认从 `\r\n` 向前。

#### 描述示例

```xml
<http_ref>
    <content>sohu.com.cn</content>
    <length>11</length>
    <offset>2</offset>
</http_ref>
```

---

### 12. HTTP_AGENT 匹配规则

#### 描述格式

```xml
<http_agent>
    <content>内容</content>
    <length>长度</length>
    [<offset>偏移</offset>]
    [<noletter>both | left | right</noletter>]
</http_agent>
```

#### 描述说明

匹配 HTTP 包的 **User-Agent 字段**在 `\r\n` 之前的值。内容为 ASCII 码，偏移可选（支持 2000 / 正数 / 负数），默认从 `\r\n` 向前。

#### 描述示例

```xml
<http_agent>
    <content>android</content>
    <length>7</length>
    <offset>0</offset>
</http_agent>
```

---

### 13. HTTP_HDR 匹配规则

#### 描述格式

```xml
<http_hdr>
    <content>内容</content>
    <length>长度</length>
    <offset>偏移</offset>
    [<noletter>both | left | right</noletter>]
</http_hdr>
```

#### 描述说明

匹配 HTTP 包在 `\r\n\r\n` **之前**（即整个 HTTP 头部区域）的值。偏移支持 2000 / 正数 / 负数。

> ⚠️ **注意**：此规则需要在符合长度的报文中进行全部搜索，容易误识别。建议优先级设置为 **2 或更低**，特殊情况特殊处理。

#### 描述示例

```xml
<http_hdr>
    <content>qq.com</content>
    <length>6</length>
    <offset>10</offset>
</http_hdr>
```

---

### 14. HTTP 匹配规则

#### 描述格式

```xml
<http>
    <content>内容</content>
    <length>长度</length>
    <offset>偏移</offset>
    [<noletter>both | left | right</noletter>]
</http>
```

#### 描述说明

匹配 HTTP 报文中的内容。偏移支持 2000 / 正数 / 负数。

> ⚠️ **注意**：此规则需要在符合长度的报文中进行全部搜索，容易误识别。建议优先级设置为 **3**，特殊情况特殊处理。

#### 描述示例

```xml
<http>
    <content>sina.com.cn</content>
    <length>11</length>
    <offset>2000</offset>
</http>
```

---

### 15. IPv6 地址匹配规则

#### 描述格式

```xml
<ipv6>
    <dir>both | in | out</dir>
    ( <start>起始IPv6地址</start>
      <end>终止IPv6地址</end> )
    | ( <self>IPv6地址</self>
        <prefix>子网掩码</prefix> )
</ipv6>
```

#### 描述说明

与 IPv4 规则类似，支持全写和简写两种 IPv6 地址格式。`prefix` 为子网前缀长度。

#### 描述示例

```xml
<!-- 范围形式 -->
<ipv6>
    <dir>both</dir>
    <start>2001::0000:1234</start>
    <end>2001::0000:5678</end>
</ipv6>

<!-- 前缀形式 -->
<ipv6>
    <dir>in</dir>
    <self>2020::ffde</self>
    <prefix>96</prefix>
</ipv6>
```

---

### 16. ssl_server 匹配规则

#### 描述格式

```xml
<ssl_server>
    <content>内容</content>
    <offset>偏移</offset>
</ssl_server>
```

#### 描述说明

匹配 HTTPS 包中的 **Server Name 字段**（TLS SNI）。内容为 ASCII 码，偏移可选（支持 2000 / 正数 / 负数），默认从 `\r\n` 向前。

#### 描述示例

```xml
<ssl_server>
    <content>www.baidu.com</content>
    <offset>2000</offset>
</ssl_server>
```

---

### 17. bundleId 匹配规则

#### 描述格式

```xml
<bundleId>
    <content>内容</content>
    <offset>偏移</offset>
</bundleId>
```

#### 描述说明

匹配 HTTP 包中的 **bundleId 字段**内容。内容为 ASCII 码，偏移可选（支持 2000 / 正数 / 负数），默认从 `\r\n` 向前。

#### 描述示例

```xml
<bundleId>
    <content>com.tencent.qq</content>
    <offset>2000</offset>
</bundleId>
```

---

## 五、编写规则注意事项

### 1. Refer 与 Host 优先级

以 app 识别为主，**Refer 优先级更高**。提取不到 Refer 字段再以 Host 为主。

### 2. Possible 规则优先级

- **非 possible 规则**：数值越小，优先级越高
- **Possible 规则**：数值越大，优先级越高（possible 规则整体优先级最低）

### 3. User-Agent 与 Host 优先级

以 app 识别为主，**User-Agent 优先级更高**。提取不到 UA 字段再以 Host 为主。

---

## 六、优先级说明

### 一、规则优先级总则

| 规则 | 说明 |
|------|------|
| **优先级范围** | 1 ~ 255，正常数值越小优先级越高 |
| **Possible 规则** | 与正常相反，数值越大优先级越高。possible 规则优先级最低 |
| **IP 规则 / 知名端口规则** | IP 规则、< 1024 端口、3306 端口的**端口规则**（与 type 平行的那种）优先级整体高于其他规则<br>除非是 IP 规则之间，否则优先级基本不起作用。书写时须确保端口确实专属于某个协议 |
| **> 1024 端口** | 默认为 possible 规则。建议用**端口子规则**并结合其他特征，尽量不写优先级 1 和 2 |
| **URL 规则（优先级=1）** | 引擎会匹配该域名的 DNS，命中的 IP 规则优先级介于一般 type 规则和 possible 规则之间 |

### 二、优先级书写约定

#### 1. 专有特征（确认是该应用独有）

- HTTP_AGENT、URL、HTTP_REF、ssl_server 等 → 优先级一般 **1 或 2**
- 特征太短或太普遍 → 先结合其他特征，否则**调低优先级，不得写 1**

#### 2. 通用规则

优先级 **不低于 5**，一般为 **5**

#### 3. 浏览器相关应用

浏览器访问产生的数据优先识别具体访问内容。优先级 **≥ 6**，一般为 **6**

#### 4. 容易误匹配的规则类型

| 规则类型 | 要求 |
|----------|------|
| **字节、字符串、http、http_hdr** | 单独使用：优先级 ≥ 3<br>结合其他特征 / 特征长度 > 20 字节：可调高 |
| **包长、数值包长** | **不允许单独使用** |
| **字节匹配** | 特征长度 > 20 字节可单独使用（全 0 除外），但优先级不得为 1 和 2<br>结合其他特征可调高 |

#### 5. A 应用连接 B 应用问题

- 同一报文存在歧义时，按优先级决定识别为谁
- 使用 UA 字段识别时，若特征太短，建议结合其他特征或加强限制（`noletter` / `nodigit`）

---

## 附录：子规则速查表

| 序号 | 规则名称 | XML 标签 | 匹配目标 | 建议优先级 |
|------|----------|----------|----------|------------|
| 1 | 字节匹配 | `<byte>` | 单字节内容 | ≥ 3（单独）；可调高（组合） |
| 2 | 字符串匹配 | `<string>` | 多字节串 | ≥ 3（单独）；可调高（组合） |
| 3 | IP 地址匹配 | `<ip>` | IPv4 地址 | 整体高于其他规则 |
| 4 | 包长匹配 | `<length>` | payload 长度范围 | 不允许单独使用 |
| 5 | 数值-包长匹配 | `<content_length>` | 数值与包长关系 | 不允许单独使用 |
| 6 | 相同数据匹配 | `<content_content>` | 两段相同数据 | — |
| 7 | URL 匹配 | `<url>` | HTTP Host 字段 | 1~2（专有特征） |
| 8 | 端口匹配（子规则） | `<port>` | 端口范围 | 结合其他特征使用 |
| 9 | HTTP Content-Length | `<http_content_length>` | Content-Length 字段 | — |
| 10 | 缓冲区匹配 | `<save_buffer>` / `<add_buffer>` / `<judge_buffer>` | 缓冲区操作 | — |
| 11 | HTTP_REF 匹配 | `<http_ref>` | HTTP Referer 字段 | 1~2（专有特征） |
| 12 | HTTP_AGENT 匹配 | `<http_agent>` | HTTP User-Agent 字段 | 1~2（专有特征） |
| 13 | HTTP_HDR 匹配 | `<http_hdr>` | HTTP 头部区域 | ≥ 2 |
| 14 | HTTP 匹配 | `<http>` | HTTP 报文全文 | ≥ 3 |
| 15 | IPv6 地址匹配 | `<ipv6>` | IPv6 地址 | 整体高于其他规则 |
| 16 | ssl_server 匹配 | `<ssl_server>` | TLS SNI 字段 | 1~2（专有特征） |
| 17 | bundleId 匹配 | `<bundleId>` | HTTP bundleId 字段 | — |

---

## 附录：Offset 取值速查表

| offset 值 | 含义 |
|-----------|------|
| `2000` | **不指定偏移**，全文搜索（仅字符串/http/http_hdr 等规则支持） |
| `≥ 3000` | 从 TCP/UDP **报头**开始（报头首字节 = 3000） |
| `0 ~ 2999` | 从 TCP/UDP **数据部分**开始（数据首字节 = 0） |
| `-1, -2, ...` | 从数据包**尾部**向前（尾部首字节 = -1） |
| `http_offset` | 从 HTTP **数据部分**开始（HTTP 报头结束后的首字节 = 0） |
