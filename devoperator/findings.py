from markdown_it import MarkdownIt
from markupsafe import Markup


# Findings come from an external model. Only the parser may create markup.
_renderer = MarkdownIt("commonmark", {"html": False}).enable("table").disable("image")


def findings_html(text):
    return Markup(_renderer.render(text or ""))


def workflow_steps(run):
    labels = ('Queue', 'Collect evidence', 'Analyze', 'Publish findings')
    stages = {'queue': 0, 'inventory': 1, 'logs': 1, 'holmes': 2, 'findings': 3}
    current = max((stages.get(event['stage'], 0) for event in run['activity']), default=0)
    steps = []
    for index, label in enumerate(labels):
        if run['status'] == 'succeeded' or index < current:
            state = 'Complete'
        elif index > current:
            state = 'Pending'
        elif run['status'] == 'failed':
            state = 'Failed'
        else:
            state = 'Queued' if run['status'] == 'queued' else 'In progress'
        steps.append({'label': label, 'state': state})
    return steps
