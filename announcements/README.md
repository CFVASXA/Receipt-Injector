# 公告在线发布指南

客户端启动时会优先从以下地址在线拉取公告（2 秒超时，逐个尝试；全部失败时用本地缓存，再失败用程序自带公告）：

1. `https://cdn.jsdelivr.net/gh/CFVASXA/Receipt-Injector@master/announcements/announcements.json`（国内推荐，CDN 加速）
2. `https://raw.githubusercontent.com/CFVASXA/Receipt-Injector/master/announcements/announcements.json`

## 一、如何在线编辑公告（网页操作，无需本地工具）

1. 打开 GitHub 仓库文件：
   https://github.com/CFVASXA/Receipt-Injector/blob/master/announcements/announcements.json
2. 点右上角铅笔图标（Edit this file）直接修改，改完点 **Commit changes** 提交到 `master`。
3. 图片：把图片文件上传到 `announcements/images/` 目录（仓库页面 → Add file → Upload files → 选择图片 → Commit）。
   然后在公告的 `"image"` 字段写相对路径，例如 `"images/baner.png"`（客户端会自动拼成完整地址）。
   也支持直接填任意公网图片 URL（`https://...`）或 `data:image/png;base64,...`。
4. 让修改立即生效：jsDelivr 会缓存旧内容，打开下面的地址刷新缓存（浏览器访问一次即可）：
   https://purge.jsdelivr.net/gh/CFVASXA/Receipt-Injector@master/announcements/announcements.json
   （不刷新的话通常几分钟内也会自动更新；raw.githubusercontent 地址实时生效。）

## 二、公告 JSON 格式

```json
{
  "announcements": [
    {
      "id": "唯一ID（已读记录按它去重，每条公告换一个新ID）",
      "title": "标题",
      "date": "2026-12-18",
      "content": "正文，支持 \n 换行",
      "image": "images/xxx.png",
      "pinned": true,
      "popup": true
    }
  ]
}
```

| 字段 | 说明 |
|---|---|
| id | 唯一标识，必须每条不同；相同 id 会被视为同一条（已读后不再弹窗） |
| title | 标题（必填） |
| date | 日期字符串，列表按它倒序排列 |
| content | 正文，支持 `\n` 换行 |
| image | 配图：相对路径 `images/xxx.png`、公网 URL、或 `data:image/png;base64,...`；留空则无图 |
| pinned | true = 置顶 |
| popup | true = 启动时自动弹窗（未读时）；false = 只在铃铛公告中心里显示 |

## 三、客户端逻辑

- 优先级：远程公告 → 本地缓存（`%LOCALAPPDATA%\Receipt\announcements_cache.json`）→ 程序目录自带 `announcements.json`。
- 已读记录：`%LOCALAPPDATA%\Receipt\seen_announcements.txt`（按公告 id 记录）。
- 新增一条公告只需给一个新 `id`；`popup=true` 时所有未读用户下次启动即弹窗。
- 想强制让所有用户重新看到某条公告：把它的 `id` 改一个新值即可。
